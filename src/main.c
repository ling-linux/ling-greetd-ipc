/*
 * ling-greetd-ipc — greetd IPC 认证辅助程序
 *
 * 封装整个 greetd PAM 认证流程，供 shell greeter 以单命令调用。
 *
 * 用法:
 *   ling-greetd-ipc login <socket> <username> <password> <cmd> [args...]
 *
 *   返回 0: 认证成功，会话已启动
 *   返回 1: 认证或通信失败（错误描述输出到 stderr）
 */

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* ---- 通用工具 ---- */

[[noreturn]] static void die(const char *msg) {
    fprintf(stderr, "ling-greetd-ipc: %s: %s\n", msg, strerror(errno));
    exit(1);
}

[[noreturn]] static void die_msg(const char *msg) {
    fprintf(stderr, "ling-greetd-ipc: %s\n", msg);
    exit(1);
}

/* ---- JSON 工具（最小化实现，不依赖外部库）---- */

/* JSON 字符串转义，结果写入 buf，最多 n 字节（含 '\0'） */
static int json_escape(char *buf, size_t n, const char *src) {
    const char *hex = "0123456789abcdef";
    char *p = buf;
    char *end = buf + n - 1; /* 保留一位给 '\0' */

    for (; *src && p < end; src++) {
        unsigned char c = (unsigned char)*src;
        switch (c) {
        case '"':  if (p + 1 < end) { *p++ = '\\'; *p++ = '"';  } break;
        case '\\': if (p + 1 < end) { *p++ = '\\'; *p++ = '\\'; } break;
        case '\b': if (p + 1 < end) { *p++ = '\\'; *p++ = 'b';  } break;
        case '\f': if (p + 1 < end) { *p++ = '\\'; *p++ = 'f';  } break;
        case '\n': if (p + 1 < end) { *p++ = '\\'; *p++ = 'n';  } break;
        case '\r': if (p + 1 < end) { *p++ = '\\'; *p++ = 'r';  } break;
        case '\t': if (p + 1 < end) { *p++ = '\\'; *p++ = 't';  } break;
        default:
            if (c < 0x20) {
                if (p + 5 < end) {
                    *p++ = '\\'; *p++ = 'u'; *p++ = '0'; *p++ = '0';
                    *p++ = hex[c >> 4];  *p++ = hex[c & 0xf];
                }
            } else {
                *p++ = c;
            }
            break;
        }
    }
    *p = '\0';
    return (int)(p - buf);
}

/* 从 JSON 字符串中提取 "type" 字段的值，写入 out（最多 n 字节） */
static int json_get_type(const char *json, char *out, size_t n) {
    const char *key = "\"type\":\"";
    const char *p = strstr(json, key);
    if (!p) return -1;
    p += strlen(key);
    char *o = out;
    char *end = out + n - 1;
    while (*p && *p != '"' && o < end) {
        if (*p == '\\' && *(p + 1)) {
            p++;
            switch (*p) {
            case '"':  *o++ = '"';  break;
            case '\\': *o++ = '\\'; break;
            case '/':  *o++ = '/';  break;
            case 'b':  *o++ = '\b'; break;
            case 'f':  *o++ = '\f'; break;
            case 'n':  *o++ = '\n'; break;
            case 'r':  *o++ = '\r'; break;
            case 't':  *o++ = '\t'; break;
            case 'u':  *o++ = '?';  if (*(p + 1)) p += 4; break;
            default:   *o++ = *p;   break;
            }
        } else {
            *o++ = *p;
        }
        p++;
    }
    *o = '\0';
    return 0;
}

/* 从 JSON 中提取 "description" 字段的值 */
static int json_get_desc(const char *json, char *out, size_t n) {
    const char *key = "\"description\":\"";
    const char *p = strstr(json, key);
    if (!p) {
        key = "\"description\": \"";
        p = strstr(json, key);
        if (!p) return -1;
    }
    p += strlen(key);
    char *o = out;
    char *end = out + n - 1;
    while (*p && *p != '"' && o < end) {
        if (*p == '\\' && *(p + 1)) {
            p++;
            switch (*p) {
            case '"': *o++ = '"'; break;
            case '\\': *o++ = '\\'; break;
            case 'n': *o++ = '\n'; break;
            case 'r': *o++ = '\r'; break;
            case 't': *o++ = '\t'; break;
            default:  *o++ = *p; break;
            }
        } else {
            *o++ = *p;
        }
        p++;
    }
    *o = '\0';
    return 0;
}

/* ---- Unix Socket 工具 ---- */

static int connect_socket(const char *path) {
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) die("socket");

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        die("connect");
    return fd;
}

/* ---- greetd IPC 帧读写 ---- */

/* 发送一帧：4 字节长度（本地字节序）+ JSON 载荷 */
static void write_frame(int fd, const char *payload) {
    uint32_t len = (uint32_t)strlen(payload);
    if (write(fd, &len, sizeof(len)) != sizeof(len))
        die("write frame header");
    if (write(fd, payload, len) != (ssize_t)len)
        die("write frame body");
}

/* 读取一帧：返回 malloc 分配的 JSON 字符串，调用者负责 free */
static char *read_frame(int fd) {
    uint32_t len;
    ssize_t n;

    n = read(fd, &len, sizeof(len));
    if (n == 0) die_msg("greetd closed connection");
    if (n != sizeof(len)) die("read frame header");

    char *buf = malloc(len + 1);
    if (!buf) die("malloc");

    size_t total = 0;
    while (total < len) {
        n = read(fd, buf + total, len - total);
        if (n <= 0) { free(buf); die("read frame body"); }
        total += (size_t)n;
    }
    buf[len] = '\0';
    return buf;
}

/* ---- JSON 消息构造 ---- */

/* 构造 create_session 消息 */
static void build_create_session(char *buf, size_t n, const char *username) {
    char esc[256];
    json_escape(esc, sizeof(esc), username);
    snprintf(buf, n, "{\"type\":\"create_session\",\"username\":\"%s\"}", esc);
}

/* 构造 post_auth_message_response 消息 */
static void build_auth_response(char *buf, size_t n, const char *password) {
    char esc[1024];
    json_escape(esc, sizeof(esc), password);
    snprintf(buf, n, "{\"type\":\"post_auth_message_response\",\"response\":\"%s\"}", esc);
}

/* 构造 start_session 消息，cmd 和 args 作为 JSON 字符串数组 */
static void build_start_session(char *buf, size_t n, int argc, char **argv) {
    size_t off = 0;
    off += (size_t)snprintf(buf + off, n - off, "{\"type\":\"start_session\",\"cmd\":[");
    for (int i = 0; i < argc && off < n; i++) {
        if (i > 0) off += (size_t)snprintf(buf + off, n - off, ",");
        char esc[1024];
        json_escape(esc, sizeof(esc), argv[i]);
        off += (size_t)snprintf(buf + off, n - off, "\"%s\"", esc);
    }
    off += (size_t)snprintf(buf + off, n - off, "],\"env\":[]}");
}

/* ---- 主逻辑 ---- */

static int do_login(const char *socket_path, const char *username,
                    const char *password, int cmd_argc, char **cmd_argv) {
    int fd = connect_socket(socket_path);

    char msg[65536];
    char type[64];
    char desc[1024];

    /* 1. create_session */
    build_create_session(msg, sizeof(msg), username);
    write_frame(fd, msg);

    /* 2. PAM 认证循环 */
    for (;;) {
        char *resp = read_frame(fd);
        if (json_get_type(resp, type, sizeof(type)) < 0) {
            fprintf(stderr, "ling-greetd-ipc: 收到无效的 greetd 响应\n");
            free(resp);
            goto fail;
        }

        if (strcmp(type, "auth_message") == 0) {
            /* 自动回复密码 */
            build_auth_response(msg, sizeof(msg), password);
            write_frame(fd, msg);
        } else if (strcmp(type, "success") == 0) {
            free(resp);
            break;
        } else if (strcmp(type, "error") == 0) {
            if (json_get_desc(resp, desc, sizeof(desc)) == 0 && desc[0]) {
                fprintf(stderr, "认证失败：%s\n", desc);
            } else {
                fprintf(stderr, "认证失败\n");
            }
            free(resp);
            goto fail;
        } else {
            fprintf(stderr, "ling-greetd-ipc: 未知的 greetd 响应类型：%s\n", type);
            free(resp);
            goto fail;
        }
        free(resp);
    }

    /* 3. start_session */
    build_start_session(msg, sizeof(msg), cmd_argc, cmd_argv);
    write_frame(fd, msg);

    /* 4. 等待最终响应 */
    {
        char *resp = read_frame(fd);
        if (json_get_type(resp, type, sizeof(type)) < 0 || strcmp(type, "success") != 0) {
            json_get_desc(resp, desc, sizeof(desc));
            fprintf(stderr, "启动会话失败：%s\n", desc[0] ? desc : "未知错误");
            free(resp);
            goto fail;
        }
        free(resp);
    }

    close(fd);
    return 0;

fail:
    close(fd);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr,
            "用法: ling-greetd-ipc login <socket> <username> <password> <cmd> [args...]\n");
        return 1;
    }

    if (strcmp(argv[1], "login") != 0) {
        fprintf(stderr, "ling-greetd-ipc: 未知命令 '%s'，当前支持: login\n", argv[1]);
        return 1;
    }

    const char *socket_path = argv[2];
    const char *username    = argv[3];
    const char *password    = argv[4];
    /* cmd = argv[5], args = argv[6..] */
    int cmd_argc = argc - 5;
    char **cmd_argv = argv + 5;

    return do_login(socket_path, username, password, cmd_argc, cmd_argv);
}
