/*
 * ling-greetd-ipc — greetd IPC 认证辅助程序
 *
 * 封装整个 greetd PAM 认证流程，供 shell greeter 以单命令调用。
 *
 * 用法：
 *   echo "密码" | ling-greetd-ipc login <socket> <username> <cmd> [args...]
 *
 *   返回 0: 认证成功，会话已启动
 *   返回 1: 认证或通信失败（错误描述输出到 stderr）
 */

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define FRAME_MAX_LEN 65536  /* greetd 响应帧最大字节数 */

/* ---- 通用工具 ---- */

__attribute__((__noreturn__)) static void die(const char *msg) {
    fprintf(stderr, "ling-greetd-ipc: %s: %s\n", msg, strerror(errno));
    exit(1);
}

__attribute__((__noreturn__)) static void die_msg(const char *msg) {
    fprintf(stderr, "ling-greetd-ipc: %s\n", msg);
    exit(1);
}

/* 从 stdin 读取密码（最多 n-1 字节，不含换行符） */
static int read_password(char *buf, size_t n) {
    if (!fgets(buf, (int)n, stdin)) return -1;
    size_t len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n') buf[len - 1] = '\0';
    return 0;
}

/* ---- JSON 工具（最小化实现，不依赖外部库）---- */

/* JSON 字符串转义，结果写入 buf，最多 n 字节（含 '\0'）。
   返回 0 = 成功，-1 = 缓冲区不足（buf 内容不完整）。 */
static int json_escape(char *buf, size_t n, const char *src) {
    const char *hex = "0123456789abcdef";
    char *p = buf;
    const char *end = buf + n - 1; /* 保留一位给 '\0' */

    for (; *src; src++) {
        unsigned char c = (unsigned char)*src;
        switch (c) {
        case '"':
            if (p + 2 > end) return -1;
            *p++ = '\\'; *p++ = '"'; break;
        case '\\':
            if (p + 2 > end) return -1;
            *p++ = '\\'; *p++ = '\\'; break;
        case '\b':
            if (p + 2 > end) return -1;
            *p++ = '\\'; *p++ = 'b'; break;
        case '\f':
            if (p + 2 > end) return -1;
            *p++ = '\\'; *p++ = 'f'; break;
        case '\n':
            if (p + 2 > end) return -1;
            *p++ = '\\'; *p++ = 'n'; break;
        case '\r':
            if (p + 2 > end) return -1;
            *p++ = '\\'; *p++ = 'r'; break;
        case '\t':
            if (p + 2 > end) return -1;
            *p++ = '\\'; *p++ = 't'; break;
        default:
            if (c < 0x20) {
                if (p + 7 > end) return -1;
                *p++ = '\\'; *p++ = 'u'; *p++ = '0'; *p++ = '0';
                *p++ = hex[c >> 4]; *p++ = hex[c & 0xf];
            } else {
                if (p + 1 > end) return -1;
                *p++ = (char)c;
            }
            break;
        }
    }
    *p = '\0';
    return 0;
}

/* 从 JSON 字符串中提取 "type" 字段的值，写入 out（最多 n 字节）。
   返回 0 = 成功，-1 = 未找到。 */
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

/* 从 JSON 中提取 "description" 字段的值。 */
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

/* 循环写入（处理短写） */
static void write_all(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n <= 0) die("write");
        p += n;
        len -= (size_t)n;
    }
}

/* 发送一帧：4 字节长度（本地字节序）+ JSON 载荷 */
static void write_frame(int fd, const char *payload) {
    uint32_t len = (uint32_t)strlen(payload);
    write_all(fd, &len, sizeof(len));
    write_all(fd, payload, len);
}

/* 循环读取（处理短读） */
static void read_all(int fd, void *buf, size_t len) {
    char *p = (char *)buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n <= 0) die("read");
        p += n;
        len -= (size_t)n;
    }
}

/* 读取一帧：返回 malloc 分配的 JSON 字符串，调用者负责 free */
static char *read_frame(int fd) {
    uint32_t len;
    read_all(fd, &len, sizeof(len));

    if (len > FRAME_MAX_LEN)
        die_msg("帧过长，greetd 响应异常");

    char *buf = malloc(len + 1);
    if (!buf) die("malloc");
    read_all(fd, buf, len);
    buf[len] = '\0';
    return buf;
}

/* ---- JSON 消息构造 ---- */

static void build_create_session(char *buf, size_t n, const char *username) {
    char esc[256];
    if (json_escape(esc, sizeof(esc), username) < 0)
        die_msg("用户名过长");
    snprintf(buf, n, "{\"type\":\"create_session\",\"username\":\"%s\"}", esc);
}

static void build_auth_response(char *buf, size_t n, const char *password) {
    char esc[1024];
    if (json_escape(esc, sizeof(esc), password) < 0)
        die_msg("密码过长");
    snprintf(buf, n, "{\"type\":\"post_auth_message_response\",\"response\":\"%s\"}", esc);
}

static void build_start_session(char *buf, size_t n, int argc, char **argv) {
    size_t off = 0;
    off += (size_t)snprintf(buf + off, n - off, "{\"type\":\"start_session\",\"cmd\":[");
    for (int i = 0; i < argc && off < n; i++) {
        if (i > 0) off += (size_t)snprintf(buf + off, n - off, ",");
        char esc[1024];
        if (json_escape(esc, sizeof(esc), argv[i]) < 0)
            die_msg("会话命令参数过长");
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
    /* 忽略 SIGPIPE，让 write() 返回 EPIPE */
    signal(SIGPIPE, SIG_IGN);

    if (argc < 5) {
        fprintf(stderr,
            "用法：echo 密码 | ling-greetd-ipc login <socket> <username> <cmd> [args...]\n");
        return 1;
    }

    if (strcmp(argv[1], "login") != 0) {
        fprintf(stderr, "ling-greetd-ipc: 未知命令 '%s'，当前支持：login\n", argv[1]);
        return 1;
    }

    const char *socket_path = argv[2];
    const char *username    = argv[3];
    /* argv[4] = cmd, argv[5..] = args */
    int cmd_argc = argc - 4;
    char **cmd_argv = argv + 4;

    /* 从 stdin 读取密码 */
    char password[1024];
    if (read_password(password, sizeof(password)) < 0)
        die_msg("无法从标准输入读取密码");
    if (password[0] == '\0')
        die_msg("密码不能为空");

    return do_login(socket_path, username, password, cmd_argc, cmd_argv);
}
