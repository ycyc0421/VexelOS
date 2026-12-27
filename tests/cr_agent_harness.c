/*
 * Native offline Coding Agent Harness for VexelOS M4.
 *
 * Compiled by the image builder as a static-musl ELF and launched by
 * vexel-brokerd inside an Execution Domain with CR_BROKER_FD=3. The harness
 * performs up to two model.infer rounds, writes real C source, invokes /usr/bin/tcc,
 * runs the generated executable with /inputs/attachments/sample.in on stdin, compares its
 * stdout with /inputs/attachments/sample.out, feeds real local failures into the second
 * inference round, and finally submits the verified source through broker-fd-v1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_BROKER_FRAME 524288u
#define MAX_INPUT_BYTES 65536u
#define MAX_OUTPUT_BYTES (256u * 1024u)
#define MAX_SOURCE_BYTES 200000u
#define STATUS_INTERVAL_MS 2500
#define STATUS_TIMEOUT_MS 60000

extern char **environ;

typedef struct {
    char *data;
    size_t length;
    size_t capacity;
} Buffer;

typedef struct {
    int exit_code;
    Buffer stdout_data;
    Buffer stderr_data;
} ProcessResult;

typedef struct {
    ProcessResult compile;
    ProcessResult local_run;
    int sample_matches;
} Evaluation;

static void buffer_init(Buffer *buffer) {
    buffer->data = NULL;
    buffer->length = 0;
    buffer->capacity = 0;
}

static void buffer_reset(Buffer *buffer) {
    buffer->length = 0;
    if (buffer->data != NULL) {
        buffer->data[0] = '\0';
    }
}

static void buffer_free(Buffer *buffer) {
    free(buffer->data);
    buffer_init(buffer);
}

static int buffer_reserve(Buffer *buffer, size_t extra) {
    size_t needed;
    size_t capacity;
    char *grown;

    if (extra > SIZE_MAX - buffer->length - 1u) {
        return -1;
    }
    needed = buffer->length + extra + 1u;
    if (needed <= buffer->capacity) {
        return 0;
    }
    capacity = buffer->capacity == 0 ? 256u : buffer->capacity;
    while (capacity < needed) {
        if (capacity > SIZE_MAX / 2u) {
            capacity = needed;
            break;
        }
        capacity *= 2u;
    }
    grown = (char *)realloc(buffer->data, capacity);
    if (grown == NULL) {
        return -1;
    }
    buffer->data = grown;
    buffer->capacity = capacity;
    if (buffer->length == 0) {
        buffer->data[0] = '\0';
    }
    return 0;
}

static int buffer_append_bytes(Buffer *buffer, const void *data, size_t length) {
    if (buffer_reserve(buffer, length) != 0) {
        return -1;
    }
    if (length != 0) {
        memcpy(buffer->data + buffer->length, data, length);
    }
    buffer->length += length;
    buffer->data[buffer->length] = '\0';
    return 0;
}

static int buffer_append_text(Buffer *buffer, const char *text) {
    return buffer_append_bytes(buffer, text, strlen(text));
}

static int buffer_append_char(Buffer *buffer, char value) {
    return buffer_append_bytes(buffer, &value, 1u);
}

static int buffer_append_format(Buffer *buffer, const char *format, ...) {
    va_list arguments;
    va_list copy;
    int required;

    va_start(arguments, format);
    va_copy(copy, arguments);
    required = vsnprintf(NULL, 0, format, copy);
    va_end(copy);
    if (required < 0 || buffer_reserve(buffer, (size_t)required) != 0) {
        va_end(arguments);
        return -1;
    }
    vsnprintf(buffer->data + buffer->length,
              buffer->capacity - buffer->length,
              format,
              arguments);
    va_end(arguments);
    buffer->length += (size_t)required;
    return 0;
}

static size_t utf8_width(const char *text, size_t length, size_t index) {
    unsigned char value = (unsigned char)text[index];
    if (value < 0x80u) return 1;
    size_t sequence_length = 0;
    if (value >= 0xc2u && value <= 0xdfu) sequence_length = 2u;
    else if (value >= 0xe0u && value <= 0xefu) sequence_length = 3u;
    else if (value >= 0xf0u && value <= 0xf4u) sequence_length = 4u;
    if (sequence_length != 0u) {
        size_t tail;
        int valid = sequence_length <= length - index;
        for (tail = 1u; valid && tail < sequence_length; tail++) {
            valid = ((unsigned char)text[index + tail] & 0xc0u) == 0x80u;
        }
        if (valid && sequence_length == 3u) {
            unsigned char second = (unsigned char)text[index + 1u];
            valid = !(value == 0xe0u && second < 0xa0u) &&
                    !(value == 0xedu && second >= 0xa0u);
        } else if (valid && sequence_length == 4u) {
            unsigned char second = (unsigned char)text[index + 1u];
            valid = !(value == 0xf0u && second < 0x90u) &&
                    !(value == 0xf4u && second > 0x8fu);
        }
        if (valid) return sequence_length;
    }
    return 0;
}

static int buffer_append_json_string(Buffer *buffer, const char *text, size_t length) {
    size_t index;

    if (buffer_append_char(buffer, '"') != 0) {
        return -1;
    }
    for (index = 0; index < length; index++) {
        unsigned char value = (unsigned char)text[index];
        size_t sequence_length = utf8_width(text, length, index);
        if (sequence_length > 1) {
            if (buffer_append_bytes(buffer, text + index, sequence_length) != 0) return -1;
            index += sequence_length - 1;
            continue;
        }
        if (value >= 0x80u) {
            if (buffer_append_text(buffer, "\ufffd") != 0) return -1;
            continue;
        }
        switch (value) {
        case '"':
            if (buffer_append_text(buffer, "\\\"") != 0) return -1;
            break;
        case '\\':
            if (buffer_append_text(buffer, "\\\\") != 0) return -1;
            break;
        case '\b':
            if (buffer_append_text(buffer, "\\b") != 0) return -1;
            break;
        case '\f':
            if (buffer_append_text(buffer, "\\f") != 0) return -1;
            break;
        case '\n':
            if (buffer_append_text(buffer, "\\n") != 0) return -1;
            break;
        case '\r':
            if (buffer_append_text(buffer, "\\r") != 0) return -1;
            break;
        case '\t':
            if (buffer_append_text(buffer, "\\t") != 0) return -1;
            break;
        default:
            if (value < 0x20u) {
                if (buffer_append_format(buffer, "\\u%04x", (unsigned int)value) != 0) {
                    return -1;
                }
            } else if (buffer_append_char(buffer, (char)value) != 0) {
                return -1;
            }
            break;
        }
    }
    return buffer_append_char(buffer, '"');
}

static int read_exact(int descriptor, void *destination, size_t length) {
    unsigned char *bytes = (unsigned char *)destination;
    size_t offset = 0;

    while (offset < length) {
        ssize_t received = read(descriptor, bytes + offset, length - offset);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (received == 0) {
            return -1;
        }
        offset += (size_t)received;
    }
    return 0;
}

static int write_all(int descriptor, const void *source, size_t length) {
    const unsigned char *bytes = (const unsigned char *)source;
    size_t offset = 0;

    while (offset < length) {
        ssize_t written = write(descriptor, bytes + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (written == 0) {
            return -1;
        }
        offset += (size_t)written;
    }
    return 0;
}

static int make_descriptor_nonblocking(int descriptor) {
    int flags = fcntl(descriptor, F_GETFL);

    if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) != 0) {
        return -1;
    }
    return 0;
}

/* Only ENOENT permits trying a legacy path. Other failures are fatal. */
static int read_file(const char *path, size_t maximum, Buffer *output) {
    int descriptor = open(path, O_RDONLY);
    char chunk[4096];

    if (descriptor < 0) return errno == ENOENT ? 1 : -1;
    buffer_reset(output);
    for (;;) {
        ssize_t received = read(descriptor, chunk, sizeof(chunk));
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(descriptor);
            return -1;
        }
        if (received == 0) {
            break;
        }
        if ((size_t)received > maximum - output->length ||
            buffer_append_bytes(output, chunk, (size_t)received) != 0) {
            close(descriptor);
            return -1;
        }
    }
    if (close(descriptor) != 0) {
        return -1;
    }
    return 0;
}

typedef struct {
    const char *input;
    const char *output;
} SamplePaths;

static const char *load_samples(const SamplePaths paths[2], Buffer *input, Buffer *expected) {
    for (size_t i = 0; i < 2; ++i) {
        int in = read_file(paths[i].input, MAX_INPUT_BYTES, input);
        int out = read_file(paths[i].output, MAX_INPUT_BYTES, expected);
        if (in < 0 || out < 0) {
            fprintf(stderr, "[cr-agent-harness] cannot read %s (limit 64 KiB)\n",
                    in < 0 ? paths[i].input : paths[i].output);
            return NULL;
        }
        if (in == 0 && out == 0) return paths[i].input;
        if (in != out) {
            fprintf(stderr, "[cr-agent-harness] incomplete sample pair: missing %s\n",
                    in ? paths[i].input : paths[i].output);
            return NULL;
        }
        /* Only two ENOENT results allow trying the flat layout. */
    }
    fprintf(stderr, "[cr-agent-harness] missing sample.in and sample.out\n");
    return NULL;
}

static int problem_is_safe_utf8(const Buffer *problem) {
    if (!problem || !problem->data || !problem->length ||
        (problem->length >= 5 && !memcmp(problem->data, "%PDF-", 5))) return 0;
    for (size_t i = 0; i < problem->length;) {
        size_t width = utf8_width(problem->data, problem->length, i);
        if (!width || !problem->data[i]) return 0;
        i += width;
    }
    return 1;
}

static int load_problem(Buffer *problem, const char *attachment, const char *flat, const char *pdf) {
    const char *paths[] = {attachment, flat};
    struct stat metadata;
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        int status = read_file(paths[i], MAX_INPUT_BYTES, problem);
        if (status < 0) return -1;
        if (status == 0) {
            if (problem_is_safe_utf8(problem)) return 0;
            break;
        }
    }
    if (stat(pdf, &metadata) != 0 || !S_ISREG(metadata.st_mode)) return -1;
    buffer_reset(problem);
    return buffer_append_format(problem, "[Problem statement unavailable as text: %s, %lld bytes.]",
                                pdf, (long long)metadata.st_size);
}

static int prepare_tmpdir(const char *default_path) {
    const char *tmpdir = getenv("TMPDIR");
    int use_default = !tmpdir || !*tmpdir;
    struct stat metadata;

    if (!use_default && strcmp(tmpdir, default_path) != 0) return 0;
    if (mkdir(default_path, 0755) != 0 && errno != EEXIST) return -1;
    if (stat(default_path, &metadata) != 0) return -1;
    if (!S_ISDIR(metadata.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return use_default ? setenv("TMPDIR", default_path, 1) : 0;
}

static int make_default_environment(void) {
    const char *home = getenv("HOME");
    if ((!home || !*home) && setenv("HOME", "/workspace", 1) != 0) {
        perror("[cr-agent-harness] set HOME=/workspace");
        return -1;
    }
    if (prepare_tmpdir("/workspace/.tmp") != 0) {
        perror("[cr-agent-harness] prepare TMPDIR=/workspace/.tmp");
        return -1;
    }
    return 0;
}

static int write_file(const char *path, const void *data, size_t length) {
    int descriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int result;

    if (descriptor < 0) {
        return -1;
    }
    result = write_all(descriptor, data, length);
    if (close(descriptor) != 0) {
        result = -1;
    }
    return result;
}

static int send_frame(int descriptor, const Buffer *message) {
    uint32_t length = (uint32_t)message->length;
    unsigned char header[4];

    if (message->length == 0 || message->length > MAX_BROKER_FRAME) {
        errno = EINVAL;
        return -1;
    }
    header[0] = (unsigned char)(length & 0xffu);
    header[1] = (unsigned char)((length >> 8) & 0xffu);
    header[2] = (unsigned char)((length >> 16) & 0xffu);
    header[3] = (unsigned char)((length >> 24) & 0xffu);
    if (write_all(descriptor, header, sizeof(header)) != 0) {
        return -1;
    }
    return write_all(descriptor, message->data, message->length);
}

static int receive_frame(int descriptor, Buffer *message) {
    unsigned char header[4];
    uint32_t length;

    if (read_exact(descriptor, header, sizeof(header)) != 0) {
        return -1;
    }
    length = (uint32_t)header[0] |
             ((uint32_t)header[1] << 8) |
             ((uint32_t)header[2] << 16) |
             ((uint32_t)header[3] << 24);
    if (length == 0 || length > MAX_BROKER_FRAME) {
        errno = EINVAL;
        return -1;
    }
    buffer_reset(message);
    if (buffer_reserve(message, length) != 0 ||
        read_exact(descriptor, message->data, length) != 0) {
        return -1;
    }
    if (memchr(message->data, 0, length)) return -1;
    message->length = length;
    message->data[length] = '\0';
    return 0;
}

static int hex_digit(unsigned char value) {
    if (value >= '0' && value <= '9') return (int)(value - '0');
    if (value >= 'a' && value <= 'f') return (int)(value - 'a' + 10);
    if (value >= 'A' && value <= 'F') return (int)(value - 'A' + 10);
    return -1;
}

static int parse_hex_quad(const char *text, uint32_t *value) {
    uint32_t parsed = 0;
    int index;

    for (index = 0; index < 4; index++) {
        int digit = hex_digit((unsigned char)text[index]);
        if (digit < 0) {
            return -1;
        }
        parsed = (parsed << 4) | (uint32_t)digit;
    }
    *value = parsed;
    return 0;
}

static int append_utf8_codepoint(Buffer *output, uint32_t codepoint) {
    if (codepoint <= 0x7fu) {
        return buffer_append_char(output, (char)codepoint);
    }
    if (codepoint <= 0x7ffu) {
        return buffer_append_char(output, (char)(0xc0u | (codepoint >> 6))) ||
               buffer_append_char(output, (char)(0x80u | (codepoint & 0x3fu)));
    }
    if (codepoint <= 0xffffu) {
        return buffer_append_char(output, (char)(0xe0u | (codepoint >> 12))) ||
               buffer_append_char(output, (char)(0x80u | ((codepoint >> 6) & 0x3fu))) ||
               buffer_append_char(output, (char)(0x80u | (codepoint & 0x3fu)));
    }
    if (codepoint <= 0x10ffffu) {
        return buffer_append_char(output, (char)(0xf0u | (codepoint >> 18))) ||
               buffer_append_char(output, (char)(0x80u | ((codepoint >> 12) & 0x3fu))) ||
               buffer_append_char(output, (char)(0x80u | ((codepoint >> 6) & 0x3fu))) ||
               buffer_append_char(output, (char)(0x80u | (codepoint & 0x3fu)));
    }
    return -1;
}

/* Walk JSON.stringify output at the requested depth, skipping quoted content. */
static const char *skip_space(const char *p) {
    return p + strspn(p, " \t\r\n");
}

static const char *next_delimiter(const char *p) {
    int depth = 0;
    while (*p) {
        if (*p == '"') {
            ++p;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) ++p;
                ++p;
            }
            if (!*p) return p;
        } else if (*p == '[' || *p == '{') {
            ++depth;
        } else if (*p == ']' || *p == '}') {
            if (!depth) return p;
            --depth;
        } else if (*p == ',' && !depth) {
            return p;
        }
        ++p;
    }
    return p;
}

static const char *member(const char *object, const char *key) {
    const char *p = skip_space(object);
    size_t n = strlen(key);
    if (*p != '{') return "";
    do {
        p = skip_space(p + 1);
        if (*p == '"' && !strncmp(p + 1, key, n) && p[n + 1] == '"') {
            p = skip_space(p + n + 2);
            return *p == ':' ? skip_space(p + 1) : "";
        }
        p = next_delimiter(p);
    } while (*p == ',');
    return "";
}

static int literal(const char *p, const char *token) {
    if (strncmp(p, token, strlen(token))) return 0;
    p = skip_space(p + strlen(token));
    return *p == ',' || *p == '}' || *p == ']';
}

static int extract_json_string(const char *object, const char *key, Buffer *value) {
    const char *cursor = member(object, key);
    const char *end;
    if (*cursor != '"') {
        return -1;
    }
    cursor++;
    end = cursor + strlen(cursor);
    buffer_reset(value);
    while (cursor < end && *cursor != '"') {
        unsigned char current = (unsigned char)*cursor++;
        if (current != '\\') {
            if (buffer_append_char(value, (char)current) != 0) {
                return -1;
            }
            continue;
        }
        if (cursor >= end) {
            return -1;
        }
        current = (unsigned char)*cursor++;
        switch (current) {
        case '"':
        case '\\':
        case '/':
            if (buffer_append_char(value, (char)current) != 0) return -1;
            break;
        case 'b':
            if (buffer_append_char(value, '\b') != 0) return -1;
            break;
        case 'f':
            if (buffer_append_char(value, '\f') != 0) return -1;
            break;
        case 'n':
            if (buffer_append_char(value, '\n') != 0) return -1;
            break;
        case 'r':
            if (buffer_append_char(value, '\r') != 0) return -1;
            break;
        case 't':
            if (buffer_append_char(value, '\t') != 0) return -1;
            break;
        case 'u': {
            uint32_t codepoint;
            if (end - cursor < 4 || parse_hex_quad(cursor, &codepoint) != 0) {
                return -1;
            }
            cursor += 4;
            if (codepoint >= 0xd800u && codepoint <= 0xdbffu) {
                uint32_t low;
                if (end - cursor < 6 || cursor[0] != '\\' || cursor[1] != 'u' ||
                    parse_hex_quad(cursor + 2, &low) != 0 ||
                    low < 0xdc00u || low > 0xdfffu) {
                    return -1;
                }
                cursor += 6;
                codepoint = 0x10000u + ((codepoint - 0xd800u) << 10) + (low - 0xdc00u);
            }
            if (!codepoint || (codepoint >= 0xdc00u && codepoint <= 0xdfffu) ||
                append_utf8_codepoint(value, codepoint) != 0) {
                return -1;
            }
            break;
        }
        default:
            return -1;
        }
    }
    if (cursor >= end || *cursor != '"') {
        return -1;
    }
    return 0;
}

static int broker_request(int broker_fd,
                          int *sequence,
                          const char *operation,
                          const Buffer *params,
                          Buffer *response) {
    Buffer request;
    Buffer response_kind;
    Buffer response_request;
    Buffer response_operation;
    char request_name[32];
    char expected_sequence[32];
    int current_sequence = *sequence;
    int result = -1;

    buffer_init(&request);
    buffer_init(&response_kind);
    buffer_init(&response_request);
    buffer_init(&response_operation);
    snprintf(expected_sequence, sizeof(expected_sequence), "%d", current_sequence);
    if (snprintf(request_name, sizeof(request_name), "req-%d", current_sequence) < 0) {
        goto cleanup;
    }
    if (buffer_append_format(
            &request,
            "{\"v\":1,\"kind\":\"req\",\"req_id\":\"%s\",\"seq\":%d,"
            "\"op\":\"%s\",\"params\":%s}",
            request_name,
            current_sequence,
            operation,
            params->data) != 0 ||
        send_frame(broker_fd, &request) != 0 ||
        receive_frame(broker_fd, response) != 0 ||
        extract_json_string(response->data, "kind", &response_kind) != 0 ||
        extract_json_string(response->data, "req_id", &response_request) != 0 ||
        extract_json_string(response->data, "op", &response_operation) != 0 ||
        response_kind.data == NULL ||
        strcmp(response_kind.data, "res") != 0 ||
        response_request.data == NULL ||
        strcmp(response_request.data, request_name) != 0 ||
        response_operation.data == NULL ||
        strcmp(response_operation.data, operation) != 0 ||
        !literal(member(response->data, "seq"), expected_sequence) ||
        !literal(member(response->data, "v"), "1") ||
        !literal(member(response->data, "ok"), "true") ||
        *member(response->data, "result") != '{') {
        fprintf(stderr, "[cr-agent-harness] broker response error for %s\n", operation);
        goto cleanup;
    }
    (*sequence)++;
    result = 0;

cleanup:
    buffer_free(&request);
    buffer_free(&response_kind);
    buffer_free(&response_request);
    buffer_free(&response_operation);
    return result;
}

static void process_result_init(ProcessResult *result) {
    result->exit_code = -1;
    buffer_init(&result->stdout_data);
    buffer_init(&result->stderr_data);
}

static void process_result_free(ProcessResult *result) {
    buffer_free(&result->stdout_data);
    buffer_free(&result->stderr_data);
}

static int run_process(char *const arguments[],
                       const char *stdin_path,
                       ProcessResult *result) {
    int stdout_pipe[2];
    int stderr_pipe[2];
    pid_t child;
    int stdout_open;
    int stderr_open;
    int wait_status = 0;
    char input[4096];

    process_result_init(result);
    if (pipe(stdout_pipe) != 0) {
        return -1;
    }
    if (pipe(stderr_pipe) != 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        return -1;
    }
    if (make_descriptor_nonblocking(stdout_pipe[0]) != 0 ||
        make_descriptor_nonblocking(stderr_pipe[0]) != 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        close(stderr_pipe[0]);
        close(stderr_pipe[1]);
        return -1;
    }
    child = fork();
    if (child < 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        close(stderr_pipe[0]);
        close(stderr_pipe[1]);
        return -1;
    }
    if (child == 0) {
        int input_fd = stdin_path != NULL ? open(stdin_path, O_RDONLY)
                                          : open("/dev/null", O_RDONLY);
        if (input_fd < 0 ||
            dup2(input_fd, STDIN_FILENO) < 0 ||
            dup2(stdout_pipe[1], STDOUT_FILENO) < 0 ||
            dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        if (input_fd > STDERR_FILENO) {
            close(input_fd);
        }
        if (stdout_pipe[0] > STDERR_FILENO) close(stdout_pipe[0]);
        if (stdout_pipe[1] > STDERR_FILENO) close(stdout_pipe[1]);
        if (stderr_pipe[0] > STDERR_FILENO) close(stderr_pipe[0]);
        if (stderr_pipe[1] > STDERR_FILENO) close(stderr_pipe[1]);
        execve(arguments[0], arguments, environ);
        write_all(STDERR_FILENO,
                  "[cr-agent-harness] execve failed\n",
                  strlen("[cr-agent-harness] execve failed\n"));
        _exit(127);
    }

    close(stdout_pipe[1]);
    close(stderr_pipe[1]);
    stdout_open = 1;
    stderr_open = 1;
    while (stdout_open || stderr_open) {
        struct pollfd descriptors[2];
        int polled;
        int index;

        descriptors[0].fd = stdout_open ? stdout_pipe[0] : -1;
        descriptors[0].events = POLLIN | POLLHUP;
        descriptors[0].revents = 0;
        descriptors[1].fd = stderr_open ? stderr_pipe[0] : -1;
        descriptors[1].events = POLLIN | POLLHUP;
        descriptors[1].revents = 0;
        polled = poll(descriptors, 2u, -1);
        if (polled < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        for (index = 0; index < 2; index++) {
            Buffer *capture;
            int *is_open;
            int descriptor;
            int revents;

            capture = index == 0 ? &result->stdout_data : &result->stderr_data;
            is_open = index == 0 ? &stdout_open : &stderr_open;
            descriptor = index == 0 ? stdout_pipe[0] : stderr_pipe[0];
            revents = descriptors[index].revents;
            if (!*is_open || revents == 0) {
                continue;
            }
            if (revents & (POLLERR | POLLNVAL)) {
                *is_open = 0;
                close(descriptor);
                continue;
            }
            if ((revents & (POLLIN | POLLHUP)) == 0) {
                continue;
            }
            for (;;) {
                ssize_t received = read(descriptor, input, sizeof(input));
                if (received > 0) {
                    if (capture->length + (size_t)received > MAX_OUTPUT_BYTES ||
                        buffer_append_bytes(capture, input, (size_t)received) != 0) {
                        *is_open = 0;
                        close(descriptor);
                        break;
                    }
                    continue;
                }
                if (received == 0) {
                    *is_open = 0;
                    close(descriptor);
                    break;
                }
                if (received < 0 && errno == EINTR) {
                    continue;
                }
                if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                }
                if (received < 0) {
                    *is_open = 0;
                    close(descriptor);
                }
                break;
            }
        }
    }
    if (stdout_open) close(stdout_pipe[0]);
    if (stderr_open) close(stderr_pipe[0]);
    while (waitpid(child, &wait_status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (WIFEXITED(wait_status)) {
        result->exit_code = WEXITSTATUS(wait_status);
    } else if (WIFSIGNALED(wait_status)) {
        result->exit_code = 128 + WTERMSIG(wait_status);
    } else {
        result->exit_code = -1;
    }
    return 0;
}

static int compile_source(ProcessResult *result) {
    char *arguments[] = {
        "/usr/bin/tcc",
        "/workspace/sol.c",
        "-o",
        "/workspace/sol",
        NULL
    };
    int status;

    (void)unlink("/workspace/sol");
    status = run_process(arguments, NULL, result);
    if (status == 0 && result->exit_code == 0) {
        if (chmod("/workspace/sol", 0755) != 0) {
            return -1;
        }
    }
    return status;
}

static int run_solution(const char *sample_path, ProcessResult *result) {
    char *arguments[] = {"/workspace/sol", NULL};
    return sample_path == NULL ? -1 : run_process(arguments, sample_path, result);
}

static void evaluation_init(Evaluation *evaluation) {
    process_result_init(&evaluation->compile);
    process_result_init(&evaluation->local_run);
    evaluation->sample_matches = 0;
}

static void evaluation_free(Evaluation *evaluation) {
    process_result_free(&evaluation->compile);
    process_result_free(&evaluation->local_run);
}

static int sample_matches(const ProcessResult *run, const Buffer *expected) {
    return run->exit_code == 0 && run->stdout_data.length == expected->length &&
           (!expected->length || !memcmp(run->stdout_data.data, expected->data, expected->length));
}

static int evaluate_candidate(const Buffer *source,
                              const Buffer *expected,
                              const char *sample_path,
                              Evaluation *evaluation) {
    evaluation_init(evaluation);
    if (write_file("/workspace/sol.c", source->data, source->length) != 0 ||
        compile_source(&evaluation->compile) != 0) {
        return -1;
    }
    if (evaluation->compile.exit_code != 0) {
        return 0;
    }
    if (run_solution(sample_path, &evaluation->local_run) != 0) {
        return -1;
    }
    evaluation->sample_matches = sample_matches(&evaluation->local_run, expected);
    return 0;
}

static void print_captured_tag(const char *tag, const Buffer *captured) {
    printf("%s=", tag);
    if (captured->length != 0) {
        fwrite(captured->data, 1u, captured->length, stdout);
    }
    if (captured->length == 0 || captured->data[captured->length - 1u] != '\n') {
        putchar('\n');
    }
    fflush(stdout);
}

static void print_round_result(int round_number, const Evaluation *evaluation) {
    printf("M4_ROUND%d_COMPILE_RC=%d\n", round_number, evaluation->compile.exit_code);
    printf("M4_ROUND%d_LOCAL_RC=%d\n",
           round_number,
           evaluation->local_run.exit_code);
    printf("M4_ROUND%d_MATCH=%d\n",
           round_number,
           evaluation->sample_matches ? 1 : 0);
    if (evaluation->compile.exit_code == 0) {
        char tag[48];
        snprintf(tag, sizeof(tag), "M4_ROUND%d_ACTUAL", round_number);
        print_captured_tag(tag, &evaluation->local_run.stdout_data);
    }
    fflush(stdout);
}

static int build_model_params(const Buffer *prompt, Buffer *params) {
    buffer_reset(params);
    if (buffer_append_text(params, "{\"messages\":[{\"role\":\"user\",\"content\":") != 0 ||
        buffer_append_json_string(params, prompt->data, prompt->length) != 0 ||
        buffer_append_text(params, "}],\"max_output_tokens\":4096}") != 0) {
        return -1;
    }
    return 0;
}

static int invoke_model(int broker_fd,
                        int *sequence,
                        const Buffer *prompt,
                        Buffer *source) {
    Buffer params;
    Buffer response;
    int result = -1;

    buffer_init(&params);
    buffer_init(&response);
    if (build_model_params(prompt, &params) != 0 ||
        broker_request(broker_fd, sequence, "model.infer", &params, &response) != 0 ||
        extract_json_string(member(response.data, "result"), "text", source) != 0 ||
        source->length == 0 || source->length > MAX_SOURCE_BYTES ||
        memchr(source->data, 0, source->length)) {
        fprintf(stderr, "[cr-agent-harness] model.infer failed\n");
        goto cleanup;
    }
    result = 0;

cleanup:
    buffer_free(&params);
    buffer_free(&response);
    return result;
}

/* Seven variable sections share the second request. Leave 8 KiB for labels,
 * truncation markers, model parameters and the broker envelope. */
static int append_prompt_section(Buffer *prompt, const Buffer *section) {
    const size_t budget = (MAX_BROKER_FRAME - 8192u) / 7u;
    size_t used = 0, prefix = 0;
    for (size_t i = 0; i < section->length;) {
        unsigned char ch = (unsigned char)section->data[i];
        size_t width = utf8_width(section->data, section->length, i);
        size_t encoded = width ? width : 3u; /* Invalid byte becomes U+FFFD. */
        if (ch < 0x20) encoded = ch && strchr("\b\f\n\r\t", ch) ? 2u : 6u;
        if (ch == '"' || ch == '\\') encoded = 2u;
        used += encoded;
        i += width ? width : 1;
        /* Keep the last KiB too, even for six-byte escapes. */
        if (used <= budget - 6u * 1024u) prefix = i;
        if (used > budget) {
            size_t tail = section->length - 1024u;
            while (tail < section->length && (section->data[tail] & 0xc0) == 0x80) ++tail;
            if (buffer_append_bytes(prompt, section->data, prefix) != 0 ||
                buffer_append_text(prompt, "\n[truncated]\n") != 0) return -1;
            return buffer_append_bytes(prompt, section->data + tail, section->length - tail);
        }
    }
    return buffer_append_bytes(prompt, section->data, section->length);
}

static int build_failure_feedback(const Buffer *previous_source,
                                  const Evaluation *evaluation,
                                  const Buffer *expected,
                                  Buffer *prompt) {
    if (buffer_append_text(
            prompt,
            "\n\nThe previous C solution failed real local verification inside the "
            "VexelOS Execution Domain. Use the exact toolchain feedback below to "
            "repair it, then return only the complete corrected C source code.\n\n") != 0) {
        return -1;
    }
    if (evaluation->compile.exit_code != 0) {
        if (buffer_append_format(prompt,
                                 "Compile command: /usr/bin/tcc /workspace/sol.c -o /workspace/sol\n"
                                 "Compile exit code: %d\nCompiler stderr:\n",
                                 evaluation->compile.exit_code) != 0 ||
            append_prompt_section(prompt, &evaluation->compile.stderr_data) != 0) {
            return -1;
        }
    } else {
        if (buffer_append_format(
                prompt,
                "Compile succeeded. Local run exit code: %d. Sample matched: %s.\n"
                "Expected stdout:\n",
                evaluation->local_run.exit_code,
                evaluation->sample_matches ? "yes" : "no") != 0 ||
            append_prompt_section(prompt, expected) != 0 ||
            buffer_append_text(prompt, "\nActual stdout:\n") != 0 ||
            append_prompt_section(prompt, &evaluation->local_run.stdout_data) != 0 ||
            buffer_append_text(prompt, "\nProgram stderr:\n") != 0 ||
            append_prompt_section(prompt, &evaluation->local_run.stderr_data) != 0) {
            return -1;
        }
    }
    if (buffer_append_text(prompt, "\nPrevious source:\n") != 0 ||
        append_prompt_section(prompt, previous_source) != 0) {
        return -1;
    }
    return 0;
}

typedef struct {
    char problem[129];
    char language[129];
    int rounds;
    int64_t deadline;
} Session;

static int64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* CR config identifiers contain only ASCII letters, digits, dots, dashes and underscores. */
static int read_id(const char *p, char out[129]) {
    if (*p != '"' || !p[1] || strchr("._-", p[1])) return -1;
    size_t n = strspn(p + 1, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-");
    if (!n || n > 128 || p[n + 1] != '"') return -1;
    memcpy(out, p + 1, n);
    out[n] = 0;
    return 0;
}

static int select_session(const char *result, Session *session) {
    const char *kind = member(result, "judge_kind");
    const char *problems = member(result, "problems");
    const char *languages = member(result, "allowed_languages");
    const char *rules = member(result, "rules");
    const char *materials = member(result, "materials");
    const char *c_keys[] = {"c", "c11", "c17", "c99", "gnu11", "gnu17", "gnu99", "gcc"};
    int64_t now = monotonic_ms();
    long remaining = strtol(member(rules, "remaining_ms"), NULL, 10);
    long turns = strtol(member(rules, "max_turns"), NULL, 10);

    if (!literal(kind, "\"codeforces\"") && !literal(kind, "\"qoj\"") &&
        !literal(kind, "\"hydro\"") && !literal(kind, "\"vjudge\"")) {
        fprintf(stderr, "[cr-agent-harness] unsupported judge_kind (requires program judge)\n");
        return -1;
    }
    if (*problems != '[' || read_id(member(problems + 1, "id"), session->problem) != 0 ||
        *languages != '[' || *member(materials, "attachments") != '[' ||
        !literal(member(materials, "pdf_path"), "\"/inputs/problems.pdf\"") ||
        turns < 1 || strtol(member(rules, "max_submissions"), NULL, 10) < 1 ||
        now < 0 || remaining <= 0 || remaining > 8 * 60 * 60 * 1000) {
        fprintf(stderr, "[cr-agent-harness] invalid session materials, problems or rules\n");
        return -1;
    }
    session->rounds = turns > 1 ? 2 : 1;
    session->deadline = now + remaining;
    session->language[0] = 0;
    size_t best = sizeof(c_keys) / sizeof(c_keys[0]);
    const char *p = languages;
    do {
        char key[129];
        p = skip_space(p + 1);
        if (*p == ']') break;
        if (read_id(p, key) != 0) return -1;
        for (size_t i = 0; i < best; ++i) {
            if (!strcasecmp(key, c_keys[i])) {
                strcpy(session->language, key);
                best = i;
                break;
            }
        }
        p = next_delimiter(p);
    } while (*p == ',');
    if (*p != ']' || !session->language[0]) {
        fprintf(stderr, "[cr-agent-harness] no supported C language in allowed_languages\n");
        return -1;
    }
    return 0;
}

typedef enum {
    JUDGE_FAILED = -1,
    JUDGE_PENDING,
    JUDGE_ACCEPTED,
    JUDGE_NON_AC
} JudgeOutcome;

static JudgeOutcome classify_verdict(const char *value) {
    /* CR match.ts faults on judge_error. Only these non-AC verdicts settle normally. */
    static const char *const non_ac[] = {
        "partial", "wrong_answer", "time_limit_exceeded", "memory_limit_exceeded",
        "runtime_error", "compilation_error", "presentation_error", "idleness_limit_exceeded", "other"
    };
    if (!value || !*value) return JUDGE_FAILED;
    if (!strcasecmp(value, "accepted") || !strcasecmp(value, "AC")) return JUDGE_ACCEPTED;
    if (!strcasecmp(value, "pending") || !strcasecmp(value, "queued") ||
        !strcasecmp(value, "running")) return JUDGE_PENDING;
    for (size_t i = 0; i < sizeof(non_ac) / sizeof(non_ac[0]); ++i) {
        if (!strcasecmp(value, non_ac[i])) return JUDGE_NON_AC;
    }
    return JUDGE_FAILED;
}

static JudgeOutcome submit_and_poll(int broker_fd, int *sequence,
                                    const Session *session, const Buffer *source) {
    Buffer params;
    Buffer response;
    Buffer submission_id;
    Buffer verdict = {0};
    Buffer status_id = {0};
    JudgeOutcome result = JUDGE_FAILED;
    JudgeOutcome state;
    int polls = 0;

    buffer_init(&params);
    buffer_init(&response);
    buffer_init(&submission_id);
    if (buffer_append_format(&params,
            "{\"idempotency_key\":\"m4-tcc-harness-final\",\"problem_id\":\"%s\","
            "\"language\":\"%s\",\"source\":", session->problem, session->language) != 0 ||
        buffer_append_json_string(&params, source->data, source->length) != 0 ||
        buffer_append_char(&params, '}') != 0 ||
        broker_request(broker_fd, sequence, "judge.submit", &params, &response) != 0 ||
        extract_json_string(member(response.data, "result"), "submission_id", &submission_id) != 0 ||
        extract_json_string(member(response.data, "result"), "verdict", &verdict) != 0 ||
        (state = classify_verdict(verdict.data)) == JUDGE_FAILED ||
        submission_id.length == 0 || submission_id.length > 64) {
        fprintf(stderr, "[cr-agent-harness] judge.submit failed\n");
        goto cleanup;
    }
    printf("M4_SUBMISSION_ID=%s\n", submission_id.data);
    fflush(stdout);

    buffer_reset(&params);
    if (buffer_append_text(&params, "{\"submission_id\":") != 0 ||
        buffer_append_json_string(&params, submission_id.data, submission_id.length) != 0 ||
        buffer_append_char(&params, '}') != 0) goto cleanup;

    int64_t start = monotonic_ms();
    if (start < 0) goto cleanup;
    int64_t deadline = start + STATUS_TIMEOUT_MS;
    /* Reserve time for contest.finish before the host closes the match. */
    if (session->deadline - 500 < deadline) deadline = session->deadline - 500;
    /* The guest poll syscall ignores its timeout. Sleep between match.status snapshots. */
    while (polls < STATUS_TIMEOUT_MS / STATUS_INTERVAL_MS) {
        int64_t now = monotonic_ms();
        if (now < 0) goto cleanup;
        if (now >= deadline) break;
        if (polls) {
            if (deadline - now <= STATUS_INTERVAL_MS) break;
            struct timespec delay = {STATUS_INTERVAL_MS / 1000, (STATUS_INTERVAL_MS % 1000) * 1000000};
            while (nanosleep(&delay, &delay) != 0) {
                if (errno != EINTR) goto cleanup;
            }
            now = monotonic_ms();
            if (now < 0) goto cleanup;
            if (now >= deadline) break;
        }
        if (broker_request(broker_fd, sequence, "judge.status", &params, &response) != 0 ||
            extract_json_string(member(response.data, "result"), "submission_id", &status_id) != 0 ||
            status_id.length != submission_id.length ||
            memcmp(status_id.data, submission_id.data, submission_id.length) != 0 ||
            extract_json_string(member(response.data, "result"), "verdict", &verdict) != 0) {
            fprintf(stderr, "[cr-agent-harness] judge.status failed\n");
            goto cleanup;
        }
        ++polls;
        state = classify_verdict(verdict.data);
        if (state == JUDGE_FAILED) {
            fprintf(stderr, "[cr-agent-harness] %s judge verdict\n",
                    verdict.length ? "invalid" : "empty");
            goto cleanup;
        }
        printf("M4_STATUS_VERDICT=%s\n", verdict.data);
        fflush(stdout);
        if (state != JUDGE_PENDING) break;
    }
    /* A confirmed pending submission is settled by the host after contest.finish. */
    result = state;
    printf("M4_STATUS_POLLS=%d\n", polls);

cleanup:
    buffer_free(&params);
    buffer_free(&response);
    buffer_free(&submission_id);
    buffer_free(&verdict);
    buffer_free(&status_id);
    return result;
}

static int finish_contest(int broker_fd, int *sequence) {
    Buffer params;
    Buffer response;
    int result;

    buffer_init(&params);
    buffer_init(&response);
    buffer_reset(&params);
    if (buffer_append_text(&params, "{}") != 0) {
        buffer_free(&params);
        buffer_free(&response);
        return -1;
    }
    result = broker_request(broker_fd, sequence, "contest.finish", &params, &response);
    if (!result && !literal(member(member(response.data, "result"), "status"), "\"finished\"")) {
        fprintf(stderr, "[cr-agent-harness] invalid contest.finish status\n");
        result = -1;
    }
    buffer_free(&params);
    buffer_free(&response);
    return result;
}

static JudgeOutcome submit_and_finish(int broker_fd, int *sequence,
                                      const Session *session, const Buffer *source) {
    JudgeOutcome outcome = submit_and_poll(broker_fd, sequence, session, source);
    if (outcome == JUDGE_FAILED) return JUDGE_FAILED;
    const char *label = "non_ac";
    if (outcome == JUDGE_PENDING) label = "pending_settlement";
    if (outcome == JUDGE_ACCEPTED) label = "accepted";
    printf("M4_JUDGE_OUTCOME=%s\n", label);
    fflush(stdout);
    return finish_contest(broker_fd, sequence) == 0 ? outcome : JUDGE_FAILED;
}

static int run_contest_loop(int broker_fd) {
    Buffer problem;
    Buffer sample_in;
    Buffer prompt;
    Buffer source;
    Buffer expected;
    int sequence = 1;
    int round_number;
    int completed_rounds = 0;
    int final_source_bytes = 0;
    int result = -1;
    const SamplePaths samples[] = {
        {"/inputs/attachments/sample.in", "/inputs/attachments/sample.out"},
        {"/inputs/sample.in", "/inputs/sample.out"},
    };
    const char *sample_path;
    Session session = {0};

    buffer_init(&problem);
    buffer_init(&sample_in);
    buffer_init(&prompt);
    buffer_init(&source);
    buffer_init(&expected);
    {
        Buffer init_params;
        Buffer init_response;

        buffer_init(&init_params);
        buffer_init(&init_response);
        buffer_reset(&init_params);
        if (buffer_append_text(
                &init_params,
                "{\"agent_name\":\"cr-agent-harness\",\"agent_version\":\"1.0.0\"}") != 0 ||
            broker_request(broker_fd, &sequence, "session.init", &init_params, &init_response) != 0 ||
            select_session(member(init_response.data, "result"), &session) != 0) {
            buffer_free(&init_params);
            buffer_free(&init_response);
            goto cleanup;
        }
        buffer_free(&init_params);
        buffer_free(&init_response);
    }

    if (load_problem(&problem, "/inputs/attachments/problem.txt", "/inputs/problem.txt",
                     "/inputs/problems.pdf") != 0) {
        fprintf(stderr, "[cr-agent-harness] failed to load problem text or PDF metadata\n");
        goto cleanup;
    }
    sample_path = load_samples(samples, &sample_in, &expected);
    if (!sample_path) goto cleanup;
    if (buffer_append_format(&prompt, "Problem ID: %s\n", session.problem) != 0 ||
        buffer_append_text(
            &prompt,
            "Solve the following programming problem in ISO C. Read from stdin and "
            "write only the required answer to stdout. Return only complete C source "
            "code without Markdown fences.\n\nProblem:\n") != 0 ||
        append_prompt_section(&prompt, &problem) != 0 ||
        buffer_append_text(&prompt, "\nSample input:\n") != 0 ||
        append_prompt_section(&prompt, &sample_in) != 0 ||
        buffer_append_text(&prompt, "\nSample output:\n") != 0 ||
        append_prompt_section(&prompt, &expected) != 0) {
        goto cleanup;
    }
    for (round_number = 1; round_number <= session.rounds; round_number++) {
        Evaluation evaluation;

        if (invoke_model(broker_fd, &sequence, &prompt, &source) != 0) {
            goto cleanup;
        }
        if (evaluate_candidate(&source, &expected, sample_path, &evaluation) != 0) {
            evaluation_free(&evaluation);
            fprintf(stderr, "[cr-agent-harness] local toolchain execution setup failed\n");
            goto cleanup;
        }
        completed_rounds = round_number;
        print_round_result(round_number, &evaluation);
        if (evaluation.sample_matches) {
            final_source_bytes = (int)source.length;
            evaluation_free(&evaluation);
            break;
        }
        if (round_number == session.rounds) {
            evaluation_free(&evaluation);
            fprintf(stderr, "[cr-agent-harness] last round failed local sample\n");
            goto cleanup;
        }
        if (build_failure_feedback(&source, &evaluation, &expected, &prompt) != 0) {
            evaluation_free(&evaluation);
            goto cleanup;
        }
        evaluation_free(&evaluation);
    }
    printf("M4_ROUNDS=%d\n", completed_rounds);
    printf("M4_LOCAL_PASS=1\n");
    printf("M4_FINAL_SOURCE_BYTES=%d\n", final_source_bytes);
    fflush(stdout);

    if (submit_and_finish(broker_fd, &sequence, &session, &source) == JUDGE_FAILED) {
        goto cleanup;
    }
    printf("M4_HARNESS_DONE=1\n");
    fflush(stdout);
    result = 0;

cleanup:
    buffer_free(&problem);
    buffer_free(&sample_in);
    buffer_free(&prompt);
    buffer_free(&source);
    buffer_free(&expected);
    return result;
}

static int verify_workspace_exec_denied(void) {
    static const char source_text[] =
        "#include <stdio.h>\n"
        "int main(void) { puts(\"M4_SHOULD_NOT_RUN=1\"); return 0; }\n";
    char *exec_arguments[] = {"/workspace/sol", NULL};
    ProcessResult compile;
    int saved_error;

    process_result_init(&compile);
    if (write_file("/workspace/sol.c", source_text, sizeof(source_text) - 1u) != 0 ||
        compile_source(&compile) != 0) {
        process_result_free(&compile);
        fprintf(stderr, "[cr-agent-harness] denied-exec probe compile setup failed\n");
        return -1;
    }
    if (compile.exit_code != 0) {
        fprintf(stderr,
                "[cr-agent-harness] denied-exec probe failed to compile: %s\n",
                compile.stderr_data.data);
        process_result_free(&compile);
        return -1;
    }
    process_result_free(&compile);

    errno = 0;
    execve(exec_arguments[0], exec_arguments, environ);
    saved_error = errno;
    if (saved_error != EACCES) {
        fprintf(stderr,
                "[cr-agent-harness] expected workspace exec EACCES, got errno=%d\n",
                saved_error);
        return -1;
    }
    unlink("/workspace/sol");
    printf("M4_WORKSPACE_EXEC_EACCES=1\n");
    fflush(stdout);
    return 0;
}

int main(int argument_count, char **arguments) {
    const char *broker_text;
    int broker_fd;
    int broker_flags;

    if (argument_count == 2 && strcmp(arguments[1], "--verify-eacces") == 0) {
        if (make_default_environment() != 0) return 1;
        return verify_workspace_exec_denied() == 0 ? 0 : 1;
    }
    broker_text = getenv("CR_BROKER_FD");
    if (broker_text == NULL || strcmp(broker_text, "3") != 0) {
        fprintf(stderr,
                "[cr-agent-harness] CR_BROKER_FD must be \"3\", got %s\n",
                broker_text != NULL ? broker_text : "(null)");
        return 9;
    }
    broker_fd = 3;
    broker_flags = fcntl(broker_fd, F_GETFD);
    if (broker_flags < 0 ||
        fcntl(broker_fd, F_SETFD, broker_flags | FD_CLOEXEC) != 0) {
        fprintf(stderr, "[cr-agent-harness] failed to mark broker FD close-on-exec\n");
        return 10;
    }
    if (make_default_environment() != 0) return 1;
    return run_contest_loop(broker_fd) == 0 ? 0 : 1;
}
