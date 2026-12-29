// Requests that a process on this node serves, as opposed to those it sends.
//
// Their connections are in active_connections too, with connection.inbound set.
// The process reads requests from such a connection and writes the responses, the
// other way around than on an outbound one, so trace_exit_read and
// trace_enter_write hand it over to inbound_request and inbound_response.
//
// Userspace only counts these requests, by status, so an event carries no more
// than what that takes: the start of an HTTP request, for its path. HTTP/2 is the
// exception, as its frames are parsed in userspace.
//
// Nothing here runs unless userspace turns the feature on: it attaches the accept
// programs, adds the connections that are already open and fills listen_ports.

#define SOCK_STREAM 1
#define SOCK_DGRAM  2

// listen_ports holds the ports that processes on this node listen on. A connection
// that is not in active_connections and whose local port is one of these is an
// inbound one: a server may accept it in one process and serve it in a child, as
// PostgreSQL does. The key has no network namespace. That matters only for a
// connection the agent does not know, made from a port that something in another
// namespace listens on.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u16));
    __uint(value_size, sizeof(__u8));
    __uint(max_entries, 4096);
} listen_ports SEC(".maps");

// inbound_requests holds the requests that are being served. It is separate from
// active_l7_requests, so that a busy server does not push out the requests that
// processes on this node are waiting for. The value is a struct l7_request with a
// shorter payload. Userspace shrinks the map when the feature is off.
#define INBOUND_PAYLOAD_SIZE 256

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct l7_request_key));
    __uint(value_size, __builtin_offsetof(struct l7_request, payload) + INBOUND_PAYLOAD_SIZE);
    __uint(max_entries, 16384);
} inbound_requests SEC(".maps");

static inline __attribute__((__always_inline__))
void add_inbound_connection(struct connection_id *cid, __u16 port, __u8 tls, __u64 flags) {
    struct connection conn = {};
    conn.timestamp = bpf_ktime_get_ns();
    conn.inbound = INBOUND;
    conn.dport = port; // the server's port, as on an outbound connection
    conn.tls = tls;
    bpf_map_update_elem(&active_connections, cid, &conn, flags);

    // A request that an earlier connection on this fd left unanswered.
    struct l7_request_key k = {};
    k.pid = cid->pid;
    k.fd = cid->fd;
    k.stream_id = -1;
    bpf_map_delete_elem(&inbound_requests, &k);
}

static inline __attribute__((__always_inline__))
int is_listen_port(__u16 port) {
    return bpf_map_lookup_elem(&listen_ports, &port) != 0;
}

// track_inbound_connection adds an unknown connection if it is an inbound one.
static inline __attribute__((__always_inline__))
int track_inbound_connection(struct connection_id *cid, struct socket_tuple *tuple, __u8 tls) {
    if (tuple->sock_type != SOCK_STREAM || !tuple->dport || !is_listen_port(tuple->sport)) {
        return 0;
    }
    add_inbound_connection(cid, tuple->sport, tls, BPF_NOEXIST);
    return 1;
}

// is_inbound_dns reports whether a socket is a DNS server's UDP socket. One such
// socket serves all clients, so it is never tracked as a connection.
static inline __attribute__((__always_inline__))
int is_inbound_dns(struct socket_tuple *tuple) {
    return tuple->sport == 53 && tuple->sock_type == SOCK_DGRAM && is_listen_port(53);
}

static inline __attribute__((__always_inline__))
int handle_accept(struct trace_event_raw_sys_exit__stub *ctx) {
    if (ctx->ret < 0) {
        return 0;
    }
    struct connection_id cid = {};
    cid.pid = bpf_get_current_pid_tgid() >> 32;
    cid.fd = ctx->ret;
    struct socket_tuple tuple = {};
    if (!get_socket_tuple_from_fd((__u32)cid.fd, &tuple)) { // a Unix socket
        return 0;
    }
    add_inbound_connection(&cid, tuple.sport, 0, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept")
int sys_exit_accept(struct trace_event_raw_sys_exit__stub *ctx) {
    return handle_accept(ctx);
}

SEC("tracepoint/syscalls/sys_exit_accept4")
int sys_exit_accept4(struct trace_event_raw_sys_exit__stub *ctx) {
    return handle_accept(ctx);
}

static inline __attribute__((__always_inline__))
int send_inbound_frames(void *ctx, struct connection_id cid, struct connection *conn, __u8 method,
                        char *payload, __u64 size, __u64 event_size, __u64 cut) {
    struct l7_event *e = reserve_l7_event();
    if (!e) {
        return 0;
    }
    e->protocol = PROTOCOL_HTTP2;
    e->method = method;
    e->flags = L7_EVENT_INBOUND | cut;
    e->duration = bpf_ktime_get_ns();
    e->payload_size = event_size;
    COPY_PAYLOAD_RINGBUF(conn, method == METHOD_HTTP2_SERVER_FRAMES ? L7_LOST_READS : L7_LOST_WRITES,
                         e->payload, size, payload);
    output_l7_event(ctx, e, cid, conn);
    return 0;
}

// is_postgres_inbound_query reports whether the server has read a query. It is
// stricter than is_postgres_query, as a server is sent much more that is not a
// query (the startup message, a password, COPY data).
static __always_inline
int is_postgres_inbound_query(char *buf, __u64 size, __u64 event_size, __u8 known) {
    if (size < 5) {
        return 0;
    }
    char cmd;
    __u32 length;
    bpf_read(buf, cmd);
    if (cmd != 'Q' && cmd != 'P' && cmd != 'B') { // simple query, Parse, Bind
        return 0;
    }
    bpf_read(buf + 1, length);
    __u64 next = 1 + (__u64)bpf_ntohl(length);
    if (next < 6) {
        return 0;
    }
    if (known) {
        return 1; // a long query may be read in several parts
    }
    if (cmd == 'Q') {
        if (next <= event_size || event_size < MAX_PAYLOAD_SIZE || next >= 1 << 24) {
            return next == event_size;
        }
        // The first part of a long query: PostgreSQL reads 8 KB at a time. Its text follows.
        bpf_read(buf + 5, cmd);
        return (cmd >= ' ' && cmd <= '~') || (cmd >= '\t' && cmd <= '\r');
    }
    // Parse and Bind are followed by another message of the extended protocol.
    if (next + 5 > size) {
        return 0;
    }
    TRUNCATE_PAYLOAD_SIZE(next);
    bpf_read(buf + next, cmd);
    return cmd == 'B' || cmd == 'D' || cmd == 'E' || cmd == 'S' || cmd == 'H';
}

#define POSTGRES_NO_QUERY     2
#define POSTGRES_NEXT_MESSAGE 3

// postgres_result_message looks at the message at offset. It returns 1 if that is
// the outcome of a query, 0 if the outcome is not in this write, POSTGRES_NO_QUERY if
// there was no query, only a statement to prepare, and otherwise POSTGRES_NEXT_MESSAGE,
// with offset moved to the next message.
static __always_inline
int postgres_result_message(char *buf, __u64 size, __u64 *offset, __s32 *status) {
    __u64 at = *offset;
    if (at + 5 > size) {
        return 0;
    }
    TRUNCATE_PAYLOAD_SIZE(at);
    char cmd;
    __u32 length;
    bpf_read(buf + at, cmd);
    if (cmd == 'E') {
        *status = STATUS_FAILED;
        return 1;
    }
    // CommandComplete, RowDescription, DataRow, EmptyQueryResponse, PortalSuspended,
    // ParameterDescription, CopyInResponse, CopyOutResponse
    if (cmd == 'C' || cmd == 'T' || cmd == 'D' || cmd == 'I' || cmd == 's' || cmd == 't' || cmd == 'G' ||
        cmd == 'H') {
        *status = STATUS_OK;
        return 1;
    }
    if (cmd == 'Z') { // ReadyForQuery
        return POSTGRES_NO_QUERY;
    }
    // ParseComplete, BindComplete, NoData, a notice and the like
    bpf_read(buf + at + 1, length);
    *offset = at + 1 + (__u64)bpf_ntohl(length);
    return POSTGRES_NEXT_MESSAGE;
}

// postgres_result finds the outcome of a query in what the server writes: see
// postgres_result_message for what it returns.
static __always_inline
int postgres_result(char *buf, __u64 size, __s32 *status) {
    __u64 offset = 0;
    int res = postgres_result_message(buf, size, &offset, status);
    if (res == POSTGRES_NEXT_MESSAGE) {
        res = postgres_result_message(buf, size, &offset, status);
    }
    if (res == POSTGRES_NEXT_MESSAGE) {
        res = postgres_result_message(buf, size, &offset, status);
    }
    if (res == POSTGRES_NEXT_MESSAGE) {
        res = postgres_result_message(buf, size, &offset, status);
    }
    return res == POSTGRES_NEXT_MESSAGE ? 0 : res;
}

// is_mysql_inbound_query is is_mysql_query, but once the protocol is known also
// accepts the first part of a long query, which a server reads in several parts.
static __always_inline
int is_mysql_inbound_query(char *buf, __u64 event_size, __u8 known, __u8 *request_type) {
    if (is_mysql_query(buf, event_size, request_type)) {
        return 1;
    }
    if (!known || event_size < 5) {
        return 0;
    }
    __u8 b[5];
    bpf_read(buf, b);
    __u64 length = (__u32)b[0] | (__u32)b[1] << 8 | (__u32)b[2] << 16;
    return b[3] == 0 && length + 4 > event_size &&
           (b[4] == MYSQL_COM_QUERY || b[4] == MYSQL_COM_STMT_EXECUTE);
}

// is_kafka_inbound_request tells Kafka from ZooKeeper, whose requests look the same
// at the start, by the client id: Kafka's is null or not empty, while the same bytes
// of a ZooKeeper request are the upper half of the length of a path.
static __always_inline
int is_kafka_inbound_request(char *buf, __u64 size, __u64 event_size, __s16 *stream_id) {
    struct {
        struct kafka_request_header h;
        __s16 client_id_length;
    } __attribute__((packed)) r = {};
    if (size < sizeof(r)) {
        return 0;
    }
    bpf_read(buf, r);
    if ((__u64)bpf_ntohl(r.h.length) + 4 != event_size) {
        return 0;
    }
    __u16 api_key = bpf_ntohs(r.h.api_key);
    __u16 api_version = bpf_ntohs(r.h.api_version);
    __u16 client_id_length = bpf_ntohs(r.client_id_length);
    if (api_key > 100 || api_version > 30 || client_id_length == 0) {
        return 0;
    }
    if (client_id_length != 0xffff && (__u64)client_id_length + sizeof(r) > size) {
        return 0;
    }
    // Clients send requests without waiting for the replies to the earlier ones.
    *stream_id = (__s16)bpf_ntohl(r.h.correlation_id);
    return 1;
}

// inbound_request handles data that a server has read: size bytes of it are at
// payload. event_size is the size to compare lengths with, see trace_exit_read.
static inline __attribute__((__always_inline__))
int inbound_request(void *ctx, struct connection_id cid, struct connection *conn, char *payload,
                    __u64 size, __u64 event_size, __u64 total_size, __u64 cut) {
    __u8 protocol = conn->protocol;
    if (protocol == PROTOCOL_HTTP2) {
        return send_inbound_frames(ctx, cid, conn, METHOD_HTTP2_CLIENT_FRAMES, payload, size, event_size, cut);
    }
    if (protocol == PROTOCOL_UNKNOWN) {
        // A protocol that is not supported: stop looking.
        if (conn->bytes_sent + conn->bytes_received >= HTTP2_DETECTION_WINDOW_BYTES + total_size) {
            return 0;
        }
        // Encrypted, unless a TLS library hook delivers the data. In a few of the
        // checks below random data would pass for a request now and then.
        if (!conn->tls) {
            __u8 record[2] = {};
            if (!conn->ciphertext && !bpf_probe_read(record, sizeof(record), payload)) {
                conn->ciphertext = record[0] == 0x16 && record[1] == 0x03; // a handshake
            }
            if (conn->ciphertext) {
                return 0;
            }
        }
    }

    __u32 zero = 0;
    struct l7_request *req = bpf_map_lookup_elem(&l7_request_heap, &zero);
    if (!req) {
        return 0;
    }
    char *p = payload;
    __u64 offset = conn->saved_bytes;
    if (offset) {
        conn->saved_bytes = 0;
        __u32 saved = conn->saved;
        __builtin_memcpy(req->payload, &saved, sizeof(saved));
        asm volatile ("%0 &= 7" : "+r"(offset));
        asm volatile ("if %0 <= %1 goto +1\n\t%0 = %1" : "+r"(size) : "i"(MAX_PAYLOAD_SIZE - 8));
        if (bpf_probe_read(req->payload + offset, size, payload)) {
            return 0;
        }
        size += offset;
        event_size += offset;
        // The same data by an address the verifier knows nothing about, like payload.
        *(volatile __u64 *)&req->ns = (__u64)req->payload;
        p = (char *)*(volatile __u64 *)&req->ns;
    }
    req->ns = bpf_ktime_get_ns();
    req->partial = 0;
    req->request_type = 0;
    req->request_id = 0;
    struct l7_request_key k = {};
    k.pid = cid.pid;
    k.fd = cid.fd;
    k.stream_id = -1;

    if (protocol == PROTOCOL_UNKNOWN || protocol == PROTOCOL_HTTP) {
        int is_http = is_http_request(p);
        if (!is_http && offset == 1) { // the saved byte was the end of the last request
            p = payload;
            size -= offset;
            event_size -= offset;
            is_http = is_http_request(p);
        }
        if (is_http) {
            conn->protocol = PROTOCOL_HTTP;
            req->protocol = PROTOCOL_HTTP;
            size = MIN(size, INBOUND_PAYLOAD_SIZE);
            req->payload_size = size;
            COPY_PAYLOAD(req->payload, size, p);
            // Replaces a request that got no response: this one is known to be the
            // start of a request, as opposed to more of the last one's body.
            bpf_map_update_elem(&inbound_requests, &k, req, BPF_ANY);
            return 0;
        }
        if (is_http2_client_preface(p, size) || // HTTP/1 can be upgraded
            // A connection that was open before the agent started has no preface.
            (conn->inbound == INBOUND_JOINED && protocol == PROTOCOL_UNKNOWN &&
             looks_like_http2_frame(p, size, METHOD_HTTP2_CLIENT_FRAMES))) {
            conn->protocol = PROTOCOL_HTTP2;
            conn->close_event = 1;
            return send_inbound_frames(ctx, cid, conn, METHOD_HTTP2_CLIENT_FRAMES, p, size, event_size, cut);
        }
    }
    // The start of a message that the server reads on its own is put in front of the
    // rest when that is read: the first byte of an HTTP request, which Go's server reads
    // to notice that the client has gone, while it still handles the last request, and
    // the 4-byte header of a MySQL, Kafka or ZooKeeper message.
    __u64 to_save = protocol == PROTOCOL_HTTP || (protocol == PROTOCOL_UNKNOWN && event_size == 1) ? 1 : 4;
    if (!offset && event_size == to_save) {
        __u32 saved = 0;
        if (bpf_probe_read(&saved, to_save == 1 ? 1 : 4, p)) {
            return 0;
        }
        conn->saved = saved;
        conn->saved_bytes = to_save;
        return 0;
    }
    if (protocol == PROTOCOL_HTTP) {
        return 0;
    }

#define INBOUND_IS(P) (protocol == PROTOCOL_UNKNOWN || protocol == P)
    if (INBOUND_IS(PROTOCOL_POSTGRES) &&
        is_postgres_inbound_query(p, size, event_size, protocol == PROTOCOL_POSTGRES)) {
        req->protocol = PROTOCOL_POSTGRES;
    } else if (INBOUND_IS(PROTOCOL_REDIS) && is_redis_command(p, size)) {
        req->protocol = PROTOCOL_REDIS;
    } else if (INBOUND_IS(PROTOCOL_MEMCACHED) && is_memcached_query(p, size)) {
        req->protocol = PROTOCOL_MEMCACHED;
    } else if (INBOUND_IS(PROTOCOL_MYSQL) &&
               is_mysql_inbound_query(p, event_size, protocol == PROTOCOL_MYSQL, &req->request_type)) {
        req->protocol = PROTOCOL_MYSQL;
        if (req->request_type == MYSQL_COM_STMT_CLOSE) { // has no response
            return 0;
        }
    } else if (INBOUND_IS(PROTOCOL_MONGO) && is_mongo_query(p, size)) {
        req->protocol = PROTOCOL_MONGO;
    } else if (INBOUND_IS(PROTOCOL_CASSANDRA) && is_cassandra_request(p, size, &k.stream_id)) {
        req->protocol = PROTOCOL_CASSANDRA;
    } else if (INBOUND_IS(PROTOCOL_CLICKHOUSE) && is_clickhouse_query(p, size)) {
        req->protocol = PROTOCOL_CLICKHOUSE;
    } else if (INBOUND_IS(PROTOCOL_KAFKA) && is_kafka_inbound_request(p, size, event_size, &k.stream_id)) {
        req->protocol = PROTOCOL_KAFKA;
    } else if (INBOUND_IS(PROTOCOL_ZOOKEEPER) && is_zk_request(p, event_size)) {
        req->protocol = PROTOCOL_ZOOKEEPER;
    } else if (INBOUND_IS(PROTOCOL_DUBBO2) && is_dubbo2_request(p, size)) {
        req->protocol = PROTOCOL_DUBBO2;
    } else if (INBOUND_IS(PROTOCOL_FOUNDATIONDB) && is_foundationdb_request(p, size)) {
        req->protocol = PROTOCOL_FOUNDATIONDB;
    } else if (protocol == PROTOCOL_DNS && is_dns_request(p, size, &k.stream_id)) {
        req->protocol = PROTOCOL_DNS;
    } else {
        return 0;
    }
#undef INBOUND_IS
    conn->protocol = req->protocol;
    req->payload_size = 0;
    // A request that is already there is this one: its first part.
    bpf_map_update_elem(&inbound_requests, &k, req, BPF_NOEXIST);
    return 0;
}

// inbound_response handles data that a server is about to write.
static inline __attribute__((__always_inline__))
int inbound_response(void *ctx, struct connection_id cid, struct connection *conn, char *payload,
                     __u64 size, __u64 event_size, __u64 total_size, __u64 cut) {
    __u8 protocol = conn->protocol;
    if (protocol == PROTOCOL_HTTP2) {
        return send_inbound_frames(ctx, cid, conn, METHOD_HTTP2_SERVER_FRAMES, payload, size, event_size, cut);
    }
    if (protocol == PROTOCOL_UNKNOWN) {
        // The requests on an HTTP/2 connection that was open before the agent started
        // may refer to headers by numbers only the server knows, and then look like
        // nothing. The status in a response is recognizable.
        if (conn->inbound == INBOUND_JOINED && http2_detection_allowed(conn) &&
            looks_like_http2_frame(payload, size, METHOD_HTTP2_SERVER_FRAMES)) {
            conn->protocol = PROTOCOL_HTTP2;
            conn->close_event = 1;
            return send_inbound_frames(ctx, cid, conn, METHOD_HTTP2_SERVER_FRAMES, payload, size, event_size, cut);
        }
        return 0;
    }
    struct l7_request_key k = {};
    k.pid = cid.pid;
    k.fd = cid.fd;
    k.stream_id = -1;
    __s32 status = STATUS_UNKNOWN;
    if (protocol == PROTOCOL_KAFKA) {
        struct kafka_response_header h = {};
        if (size < sizeof(h)) {
            return 0;
        }
        bpf_read(payload, h);
        k.stream_id = (__s16)bpf_ntohl(h.correlation_id);
    } else if (protocol == PROTOCOL_CASSANDRA) {
        if (!is_cassandra_response(payload, size, &k.stream_id, &status)) {
            return 0;
        }
    } else if (protocol == PROTOCOL_DNS) {
        if (!is_dns_response(payload, size, &k.stream_id, &status)) {
            return 0;
        }
    }
    struct l7_request *req = bpf_map_lookup_elem(&inbound_requests, &k);
    if (!req) {
        return 0;
    }

    int response = 0;
    if (protocol == PROTOCOL_KAFKA || protocol == PROTOCOL_CASSANDRA || protocol == PROTOCOL_DNS) {
        response = 1;
    } else if (protocol == PROTOCOL_HTTP) {
        // An interim response (100 Continue) is followed by the final one.
        if (!is_http_response(payload, &status) || (status < 200 && status != 101)) {
            return 0;
        }
        response = 1;
    } else if (protocol == PROTOCOL_POSTGRES) {
        response = postgres_result(payload, size, &status);
        if (!response) {
            return 0;
        }
    } else if (protocol == PROTOCOL_REDIS) {
        response = is_redis_response(payload, size, &status);
    } else if (protocol == PROTOCOL_MEMCACHED) {
        response = is_memcached_response(payload, size, &status);
    } else if (protocol == PROTOCOL_MYSQL) {
        __u32 statement_id = 0;
        response = is_mysql_response(payload, size, req->request_type, &statement_id, &status);
    } else if (protocol == PROTOCOL_MONGO) {
        response = is_mongo_response(payload, size, 0) == 1;
    } else if (protocol == PROTOCOL_CLICKHOUSE) {
        response = is_clickhouse_response(payload, size, &status);
        if (!response) {
            return 0;
        }
    } else if (protocol == PROTOCOL_ZOOKEEPER) {
        response = is_zk_response(payload, total_size, &status, 0) == 1;
    } else if (protocol == PROTOCOL_DUBBO2) {
        response = is_dubbo2_response(payload, &status);
    } else if (protocol == PROTOCOL_FOUNDATIONDB) {
        response = is_foundationdb_response(payload, size, &status);
        if (response == 2) { // partial
            return 0;
        }
    }

    struct l7_event *e = reserve_l7_event();
    if (response == 1 && e) {
        e->protocol = protocol;
        e->status = status;
        e->flags = L7_EVENT_INBOUND;
        e->duration = bpf_ktime_get_ns() - req->ns;
        __u64 n = req->payload_size; // 0 unless it is HTTP
        asm volatile ("if %0 <= %1 goto +1\n\t%0 = %1" : "+r"(n) : "i"(INBOUND_PAYLOAD_SIZE));
        e->payload_size = n;
        if (n && bpf_probe_read(e->payload, n, req->payload)) {
            return 0;
        }
        output_l7_event(ctx, e, cid, conn);
    }
    bpf_map_delete_elem(&inbound_requests, &k);
    return 0;
}
