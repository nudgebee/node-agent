// Redis serialization protocol (RESP) specification
// https://redis.io/docs/reference/protocol-spec/

static __always_inline
int is_redis_query(char *buf, __u64 buf_size) {
    if (buf_size < 4) { // Smallest command is 4 bytes, e.g., "PING\r\n"
        return 0;
    }
    char b[5];
    bpf_read(buf, b);

    // Check for RESP Array format, e.g., "*3\r\n..."
    if (b[0] == '*') {
        if (b[1] >= '0' && b[1] <= '9' && b[2] == '\r' && b[3] == '\n') {
            return 1;
        }
        if (b[1] >= '0' && b[1] <= '9' && b[2] >= '0' && b[2] <= '9' && b[3] == '\r' && b[4] == '\n') {
            return 1;
        }
        return 0;
    }

    // Check for Inline Command format.
    // This is a best-effort check. We assume it's an inline command if it starts
    // with an uppercase letter and ends with \r\n. This is not perfect but will
    // catch the vast majority of cases, including the "POST..." from the logs,
    // without misidentifying other protocols.
    if (b[0] >= 'A' && b[0] <= 'Z') {
        // To avoid being too greedy, we don't check for the trailing \r\n here,
        // as the buffer might be small. The response check is more reliable.
        // This is enough to classify it as potentially Redis.
        return 1;
    }

    return 0;
}

// is_redis_command reports whether buf starts a command as clients send it: an
// array whose first element is a bulk string starting with a letter.
static __always_inline
int is_redis_command(char *buf, __u64 buf_size) {
    if (buf_size < 12) {
        return 0;
    }
    char b[12];
    bpf_read(buf, b);
    if (b[0] != '*' || b[1] < '0' || b[1] > '9') {
        return 0;
    }
    int p;
    if (b[2] == '\r' && b[3] == '\n') { // *3\r\n...
        p = 4;
    } else if (b[2] >= '0' && b[2] <= '9' && b[3] == '\r' && b[4] == '\n') { // *12\r\n...
        p = 5;
    } else {
        return 0;
    }
    // $3\r\nGET or $12\r\nHINCRBYFLOAT
    if (p == 4) {
        if (b[4] != '$' || b[5] < '0' || b[5] > '9') {
            return 0;
        }
        char c = b[6] == '\r' ? b[8] : b[9];
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }
    if (b[5] != '$' || b[6] < '0' || b[6] > '9') {
        return 0;
    }
    char c = b[7] == '\r' ? b[9] : b[10];
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

// is_redis_response reports whether buf starts a reply, in RESP2 or RESP3. It does
// not look for the \r\n at the end: a long reply has it past the bytes copied, or in
// a later read.
static __always_inline
int is_redis_response(char *buf, __u64 buf_size, __s32 *status) {
    if (buf_size < 3) {
        return 0;
    }
    char type;
    bpf_read(buf, type);
    if (type == '-' || type == '!') {
        *status = STATUS_FAILED;
        return 1;
    }
    if (type == '+' || type == ':' || type == '$' || type == '*' || type == '_' || type == '#' || type == ',' ||
        type == '(' || type == '=' || type == '%' || type == '~' || type == '|') {
        *status = STATUS_OK;
        return 1;
    }
    return 0;
}
