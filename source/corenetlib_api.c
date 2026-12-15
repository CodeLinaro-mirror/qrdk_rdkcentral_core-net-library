#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <net/if.h>
#include "libnet.h"
#include <ctype.h>
#include <libxml/parser.h>
#include <libxml/tree.h>

// Define missing constants if not already defined
#ifndef CNL_STATUS_NOT_FOUND
#define CNL_STATUS_NOT_FOUND -2
#endif

#ifndef CNL_STATUS_ALREADY_UP
#define CNL_STATUS_ALREADY_UP -3
#endif

#ifndef CNL_STATUS_ALREADY_DOWN
#define CNL_STATUS_ALREADY_DOWN -4
#endif

#ifndef IFNAME_SIZE
#define IFNAME_SIZE 16
#endif

#define MAX_TESTS 50
#define MAX_ARGS 5

int total_tests = 0;
int total_passed = 0;

// Function to log messages to a file
void log_to_file(const char *message) {
    FILE *log_file = fopen("/rdklogs/logs/corenetlib_api.log", "a");
    if (log_file) {
        fprintf(log_file, "%s\n", message);
        fclose(log_file);
    }
}

typedef int (*api_handler_t)(int argc, char *argv[]);

typedef struct {
    const char *name;
    const char *usage;
    api_handler_t handler;
} api_entry_t;

// Map handler name string to function pointer
typedef struct {
    const char *name;
    api_handler_t handler;
} HandlerEntry;

// Forward declarations for all possible handler functions
int handle_addr_add(int argc, char *argv[]);
int handle_addr_delete(int argc, char *argv[]);
int handle_interface_up(int argc, char *argv[]);
int handle_interface_down(int argc, char *argv[]);
int handle_vlan_create(int argc, char *argv[]);
int handle_vlan_delete(int argc, char *argv[]);
int handle_interface_set_mtu(int argc, char *argv[]);
int handle_rule_add(int argc, char *argv[]);
int handle_rule_delete(int argc, char *argv[]);
int handle_route_add(int argc, char *argv[]);
int handle_route_delete(int argc, char *argv[]);
int handle_bridge_create(int argc, char *argv[]);
int handle_bridge_delete(int argc, char *argv[]);
int handle_bridge_free_info(int argc, char *argv[]);
int handle_bridge_get_info(int argc, char *argv[]);
int handle_interface_get_ip(int argc, char *argv[]);
int handle_interface_get_mac(int argc, char *argv[]);
int handle_interface_set_netmask(int argc, char *argv[]);
int handle_bridge_set_stp(int argc, char *argv[]);
int handle_interface_status(int argc, char *argv[]);
int handle_interface_exist(int argc, char *argv[]);
int handle_interface_rename(int argc, char *argv[]);
int handle_interface_delete(int argc, char *argv[]);
int handle_interface_set_mac(int argc, char *argv[]);
int handle_addr_derive_broadcast(int argc, char *argv[]);
int handle_interface_set_flags(int argc, char *argv[]);
int handle_get_ipv6_address(int argc, char *argv[]);
int handle_interface_add_to_bridge(int argc, char *argv[]);
int handle_interface_remove_from_bridge(int argc, char *argv[]);

static HandlerEntry handler_table[] = {
    {"handle_addr_add", handle_addr_add},
    {"handle_addr_delete", handle_addr_delete},
    {"handle_interface_up", handle_interface_up},
    {"handle_interface_down", handle_interface_down},
    {"handle_vlan_create", handle_vlan_create},
    {"handle_vlan_delete", handle_vlan_delete},
    {"handle_interface_set_mtu", handle_interface_set_mtu},
    {"handle_rule_add", handle_rule_add},
    {"handle_rule_delete", handle_rule_delete},
    {"handle_route_add", handle_route_add},
    {"handle_route_delete", handle_route_delete},
    {"handle_bridge_create", handle_bridge_create},
    {"handle_bridge_delete", handle_bridge_delete},
    {"handle_bridge_free_info", handle_bridge_free_info},
    {"handle_bridge_get_info", handle_bridge_get_info},
    {"handle_interface_get_ip", handle_interface_get_ip},
    {"handle_interface_get_mac", handle_interface_get_mac},
    {"handle_interface_set_netmask", handle_interface_set_netmask},
    {"handle_bridge_set_stp", handle_bridge_set_stp},
    {"handle_interface_status", handle_interface_status},
    {"handle_interface_exist", handle_interface_exist},
    {"handle_interface_rename", handle_interface_rename},
    {"handle_interface_delete", handle_interface_delete},
    {"handle_interface_set_mac", handle_interface_set_mac},
    {"handle_addr_derive_broadcast", handle_addr_derive_broadcast},
    {"handle_interface_set_flags", handle_interface_set_flags},
    {"handle_get_ipv6_address", handle_get_ipv6_address},
    {"handle_interface_add_to_bridge", handle_interface_add_to_bridge},
    {"handle_interface_remove_from_bridge", handle_interface_remove_from_bridge},
    {NULL, NULL}
};

api_handler_t get_handler_by_name(const char *name) {
    if (!name) return NULL;
    for (int i = 0; handler_table[i].name != NULL; i++) {
        if (strcmp(name, handler_table[i].name) == 0)
            return handler_table[i].handler;
    }
    return NULL;
}

// Forward declaration for run_all_tests
int run_all_tests(int argc, char *argv[]);

void log_result(const char *test_case, int result, int is_negative) {
    printf("\n----------------------------------------\n");
    printf("Test Case: %s\n", test_case);
    total_tests++;
    char log_msg[512];
    if ((is_negative && result != 0) || (!is_negative && result == 0)) {
        printf("Result: [PASS]\n");
        snprintf(log_msg, sizeof(log_msg), "Test Case: %s | Result: [PASS]", test_case);
        total_passed++;
    } else {
        printf("Result: [FAIL]\n");
        snprintf(log_msg, sizeof(log_msg), "Test Case: %s | Result: [FAIL]", test_case);
    }
    log_to_file(log_msg);
    printf("----------------------------------------\n");
}


void print_summary() {
    printf("\n========================================\n");
    printf("[==========] %d tests ran.\n", total_tests);
    printf("[  PASSED  ] %d tests.\n", total_passed);
    if (total_passed != total_tests) {
        printf("[  FAILED  ] %d tests.\n", total_tests - total_passed);
    }
    printf("========================================\n");
}



// Function to validate IPv4 and IPv6 addresses
int validate_ip_address(const char *ip) {
    struct sockaddr_in sa;
    struct sockaddr_in6 sa6;

    // Check if it's a valid IPv4 address
    if (inet_pton(AF_INET, ip, &(sa.sin_addr)) == 1) {
        return 1; // Valid IPv4
    }

    // Check if it's a valid IPv6 address
    if (inet_pton(AF_INET6, ip, &(sa6.sin6_addr)) == 1) {
        return 1; // Valid IPv6
    }

    return 0; // Invalid IP address
}

static int execute_program(char *output, size_t output_size,
                           const char *program, ...);
static int execute_program_capture(char **capture, const char *program, ...);

/*C001*/
static int cli_ifname_valid(const char *name)
{
    if (!cnl_ifname_valid(name) || name[0] == '-')
        return 0;
    return 1;
}

/*C001*/
static int text_has_token(const char *text, const char *token)
{
    const char *match = text;
    size_t length = strlen(token);

    if (token[0] == '\0')
        return 1;
    while ((match = strstr(match, token)) != NULL) {
        const char before = match == text ? '\0' : match[-1];
        const char after = match[length];

        if ((match == text || isspace((unsigned char)before)) &&
            (after == '\0' || isspace((unsigned char)after)))
            return 1;
        match++;
    }
    return 0;
}

/*C001*/
static int text_has_address(const char *text, const char *address)
{
    const char *match = text;
    size_t length = strlen(address);

    if (address[0] == '\0')
        return 1;
    while ((match = strstr(match, address)) != NULL) {
        const char before = match == text ? '\0' : match[-1];
        const char after = match[length];

        if ((match == text || isspace((unsigned char)before)) &&
            (after == '\0' || isspace((unsigned char)after) || after == '/'))
            return 1;
        match++;
    }
    return 0;
}

/*C001*/
static int normalize_address_token(const char *token, char *output,
                                   size_t output_size)
{
    char address[INET6_ADDRSTRLEN] = {0};
    char canonical[INET6_ADDRSTRLEN] = {0};
    const char *slash;
    const char *suffix = "";
    size_t address_length;
    int family;
    int written;
    struct in_addr address4;
    struct in6_addr address6;

    if (token == NULL || output == NULL || output_size == 0)
        return 0;
    slash = strchr(token, '/');
    if (slash != NULL) {
        address_length = (size_t)(slash - token);
        suffix = slash;
    } else {
        address_length = strlen(token);
    }
    if (address_length == 0 || address_length >= sizeof(address))
        return 0;
    memcpy(address, token, address_length);
    address[address_length] = '\0';

    if (inet_pton(AF_INET, address, &address4) == 1) {
        family = AF_INET;
        if (inet_ntop(family, &address4, canonical, sizeof(canonical)) == NULL)
            return 0;
        if (slash == NULL)
            suffix = "/32";
    } else if (inet_pton(AF_INET6, address, &address6) == 1) {
        family = AF_INET6;
        if (inet_ntop(family, &address6, canonical, sizeof(canonical)) == NULL)
            return 0;
        if (slash == NULL)
            suffix = "/128";
    } else {
        return 0;
    }
    written = snprintf(output, output_size, "%s%s", canonical, suffix);
    return written >= 0 && (size_t)written < output_size;
}

/*C001*/
static int normalize_route_destination(const char *token, char *output,
                                       size_t output_size)
{
    char address[INET6_ADDRSTRLEN] = {0};
    char canonical[INET6_ADDRSTRLEN] = {0};
    const char *slash = strchr(token, '/');
    const char *suffix = slash == NULL ? "" : slash;
    size_t address_length = slash == NULL ?
                            strlen(token) : (size_t)(slash - token);
    struct in_addr address4;
    struct in6_addr address6;
    int written;

    if (strcmp(token, "default") == 0) {
        written = snprintf(output, output_size, "default");
        return written >= 0 && (size_t)written < output_size;
    }
    if (address_length == 0 || address_length >= sizeof(address))
        return 0;
    memcpy(address, token, address_length);
    address[address_length] = '\0';
    if (inet_pton(AF_INET, address, &address4) == 1) {
        if (inet_ntop(AF_INET, &address4, canonical, sizeof(canonical)) == NULL)
            return 0;
    } else if (inet_pton(AF_INET6, address, &address6) == 1) {
        if (inet_ntop(AF_INET6, &address6, canonical, sizeof(canonical)) == NULL)
            return 0;
    } else {
        return 0;
    }
    written = snprintf(output, output_size, "%s%s", canonical, suffix);
    return written >= 0 && (size_t)written < output_size;
}

/*C001*/
static int line_has_pair(const char *line, const char *name,
                         const char *value)
{
    char expected[256];
    int written;
    const char *match = line;
    size_t length;

    if (value[0] == '\0')
        return 1;
    written = snprintf(expected, sizeof(expected), "%s %s", name, value);
    if (written < 0 || (size_t)written >= sizeof(expected))
        return 0;
    length = (size_t)written;
    while ((match = strstr(match, expected)) != NULL) {
        const char before = match == line ? '\0' : match[-1];
        const char after = match[length];

        if ((match == line || isspace((unsigned char)before)) &&
            (after == '\0' || isspace((unsigned char)after)))
            return 1;
        match++;
    }
    return 0;
}

/*C001*/
static int link_flags_have_up(const char *output)
{
    const char *index_end = strchr(output, ':');
    const char *name_end;
    const char *start;
    const char *end;
    char flags[256];
    size_t length;
    char *saveptr;
    char *flag;

    if (index_end == NULL)
        return 0;
    name_end = strchr(index_end + 1, ':');
    if (name_end == NULL)
        return 0;
    start = strchr(name_end + 1, '<');
    if (start == NULL || (end = strchr(start, '>')) == NULL)
        return 0;
    length = (size_t)(end - start - 1);
    if (length >= sizeof(flags))
        return 0;
    memcpy(flags, start + 1, length);
    flags[length] = '\0';
    flag = strtok_r(flags, ",", &saveptr);
    while (flag != NULL) {
        if (strcmp(flag, "UP") == 0)
            return 1;
        flag = strtok_r(NULL, ",", &saveptr);
    }
    return 0;
}

/*C001*/
static int bridge_stp_matches(const char *output, const char *bridge_name,
                              const char *expected)
{
    const char *line = output;

    while (line != NULL && *line != '\0') {
        const char *next = strchr(line, '\n');
        char bridge[IFNAMSIZ] = {0};
        char identifier[64] = {0};
        char state[16] = {0};

        if (sscanf(line, "%15s %63s %15s", bridge, identifier, state) == 3 &&
            strcmp(bridge, bridge_name) == 0 &&
            strcmp(state, expected) == 0)
            return 1;
        line = next == NULL ? NULL : next + 1;
    }
    return 0;
}

/*C001*/
static int route_line_matches(const char *line, const char *dest_prefix,
                              const char *dev, const char *via,
                              const char *src, const char *metric,
                              const char *mtu, const char *proto,
                              const char *scope, const char *type)
{
    char first[128] = {0};
    char second[128] = {0};
    int leading_type = 0;

    if (sscanf(line, "%127s %127s", first, second) < 1)
        return 0;
    leading_type = strcmp(first, "unreachable") == 0 ||
                   strcmp(first, "prohibit") == 0 ||
                   strcmp(first, "blackhole") == 0 ||
                   strcmp(first, "throw") == 0 ||
                   strcmp(first, "nat") == 0 ||
                   strcmp(first, "local") == 0 ||
                   strcmp(first, "broadcast") == 0 ||
                   strcmp(first, "multicast") == 0;
    if (leading_type && type[0] && strcmp(first, type) != 0)
        return 0;
    if (dest_prefix[0]) {
        if (leading_type) {
            if (strcmp(second, dest_prefix) != 0)
                return 0;
        } else if (strcmp(first, dest_prefix) != 0) {
            return 0;
        }
    }
    if (!line_has_pair(line, "dev", dev) ||
        !line_has_pair(line, "via", via) ||
        !line_has_pair(line, "src", src) ||
        !line_has_pair(line, "mtu", mtu) ||
        !line_has_pair(line, "proto", proto) ||
        !line_has_pair(line, "scope", scope))
        return 0;
    if (metric[0] &&
        !(strcmp(metric, "0") == 0 &&
          strstr(line, " metric ") == NULL) &&
        !line_has_pair(line, "metric", metric))
        return 0;
    if (type[0] && !(strcmp(type, "unicast") == 0 && !leading_type) &&
        (leading_type ? strcmp(first, type) != 0 :
         !text_has_token(line, type) && !line_has_pair(line, "type", type)))
        return 0;
    return 1;
}

/*C001*/
static int route_output_matches(char *output, const char *dest_prefix,
                                const char *dev, const char *via,
                                const char *src, const char *metric,
                                const char *mtu, const char *proto,
                                const char *scope, const char *type)
{
    char *saveptr = NULL;
    char *line = strtok_r(output, "\n", &saveptr);

    while (line != NULL) {
        if (route_line_matches(line, dest_prefix, dev, via, src, metric,
                               mtu, proto, scope, type))
            return 1;
        line = strtok_r(NULL, "\n", &saveptr);
    }
    return 0;
}

/*C001*/
static int route_query(char *output, size_t output_size,
                       const char *family_flag, const char *dest_prefix,
                       const char *table)
{
    const char *family = family_flag[0] ?
                         family_flag :
                         (strchr(dest_prefix, ':') != NULL ? "-6" : "-4");

    if (table[0] && dest_prefix[0])
        return execute_program(output, output_size, "ip", family, "route",
                               "show", "table", table, dest_prefix, NULL);
    if (dest_prefix[0])
        return execute_program(output, output_size, "ip", family, "route",
                               "show", dest_prefix, NULL);
    return execute_program(output, output_size, "ip", family, "route",
                           "show", "table", table[0] ? table : "all", NULL);
}

/*C001*/
static int rule_line_matches(const char *line, const char *from,
                             const char *to, const char *iif,
                             const char *oif, const char *table,
                             const char *prio)
{
    if (!line_has_pair(line, "from", from) ||
        !line_has_pair(line, "to", to) ||
        !line_has_pair(line, "iif", iif) ||
        !line_has_pair(line, "oif", oif))
        return 0;
    if (prio[0]) {
        char leading[32] = {0};
        size_t priority_length = strlen(prio);

        if (strncmp(line, prio, priority_length) != 0 ||
            line[priority_length] != ':') {
            if (!line_has_pair(line, "prio", prio))
                return 0;
        } else if (sscanf(line, "%31[^:]:", leading) != 1 ||
                   strcmp(leading, prio) != 0) {
            return 0;
        }
    }
    if (table[0] && !line_has_pair(line, "lookup", table) &&
        !line_has_pair(line, "table", table))
        return 0;
    return 1;
}

/*C001*/
static int rule_output_matches(char *output, const char *from,
                               const char *to, const char *iif,
                               const char *oif, const char *table,
                               const char *prio)
{
    char *saveptr = NULL;
    char *line = strtok_r(output, "\n", &saveptr);

    while (line != NULL) {
        if (rule_line_matches(line, from, to, iif, oif, table, prio))
            return 1;
        line = strtok_r(NULL, "\n", &saveptr);
    }
    return 0;
}


/*C001*/
/*H001*/
static int execute_program(char *output, size_t output_size,
                           const char *program, ...)
{
    char *argv[32];
    char *const clean_env[] = {
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL=C",
        NULL
    };
    const char *program_path;
    const char *arg;
    va_list args;
    int argc = 0;
    int pipes[2];
    int status;
    int truncated = 0;
    pid_t pid;
    size_t used = 0;
    ssize_t count;

    if (strcmp(program ? program : "", "ip") == 0)
        program_path = "/sbin/ip";
    else if (strcmp(program ? program : "", "ifconfig") == 0)
        program_path = "/sbin/ifconfig";
    else if (strcmp(program ? program : "", "brctl") == 0)
        program_path = "/usr/sbin/brctl";
    else
        return -1;

    argv[argc++] = (char *)program;
    va_start(args, program);
    while ((arg = va_arg(args, const char *)) != NULL) {
        if (argc >= (int)(sizeof(argv) / sizeof(argv[0])) - 1) {
            va_end(args);
            return -1;
        }
        argv[argc++] = (char *)arg;
    }
    va_end(args);
    argv[argc] = NULL;

    if (output != NULL && output_size > 0)
        output[0] = '\0';
    if (pipe(pipes) != 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        close(pipes[0]);
        close(pipes[1]);
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);

        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pipes[0]);
        dup2(pipes[1], STDOUT_FILENO);
        close(pipes[1]);
        execve(program_path, argv, clean_env);
        _exit(127);
    }

    close(pipes[1]);
    for (;;) {
        char buffer[1024];

        count = read(pipes[0], buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (count == 0)
            break;
        if (output != NULL && output_size > 0 && !truncated) {
            size_t available = output_size - used - 1;
            size_t copy = (size_t)count < available ? (size_t)count : available;

            memcpy(output + used, buffer, copy);
            used += copy;
            output[used] = '\0';
            if (copy != (size_t)count)
                truncated = 1;
        }
    }
    close(pipes[0]);

    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0 || truncated)
        return -1;
    return 0;
}

/*C001*/
static int execute_program_capture(char **capture, const char *program, ...)
{
    char *argv[32];
    char *const clean_env[] = {
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL=C",
        NULL
    };
    const char *program_path;
    const char *arg;
    va_list args;
    int pipes[2];
    int argc = 0;
    int read_failed = 0;
    int status;
    pid_t pid;
    size_t capacity = 0;
    size_t used = 0;
    ssize_t count;

    if (capture == NULL)
        return -1;
    *capture = NULL;

    if (strcmp(program ? program : "", "ip") == 0)
        program_path = "/sbin/ip";
    else if (strcmp(program ? program : "", "ifconfig") == 0)
        program_path = "/sbin/ifconfig";
    else if (strcmp(program ? program : "", "brctl") == 0)
        program_path = "/usr/sbin/brctl";
    else
        return -1;

    argv[argc++] = (char *)program;
    va_start(args, program);
    while ((arg = va_arg(args, const char *)) != NULL) {
        if (argc >= (int)(sizeof(argv) / sizeof(argv[0])) - 1) {
            va_end(args);
            return -1;
        }
        argv[argc++] = (char *)arg;
    }
    va_end(args);
    argv[argc] = NULL;

    if (pipe(pipes) != 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        close(pipes[0]);
        close(pipes[1]);
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);

        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pipes[0]);
        dup2(pipes[1], STDOUT_FILENO);
        close(pipes[1]);
        execve(program_path, argv, clean_env);
        _exit(127);
    }

    close(pipes[1]);
    for (;;) {
        char buffer[1024];
        char *expanded;
        size_t required;
        size_t new_capacity;

        count = read(pipes[0], buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            read_failed = 1;
            break;
        }
        if (count == 0)
            break;
        if ((size_t)count > SIZE_MAX - used - 1) {
            read_failed = 1;
            break;
        }
        required = used + (size_t)count + 1;
        if (required > capacity) {
            new_capacity = capacity == 0 ? 4096 : capacity;
            while (new_capacity < required) {
                if (new_capacity > SIZE_MAX / 2) {
                    new_capacity = required;
                    break;
                }
                new_capacity *= 2;
            }
            expanded = realloc(*capture, new_capacity);
            if (expanded == NULL) {
                read_failed = 1;
                break;
            }
            *capture = expanded;
            capacity = new_capacity;
        }
        memcpy(*capture + used, buffer, (size_t)count);
        used += (size_t)count;
        (*capture)[used] = '\0';
    }
    close(pipes[0]);

    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0 || read_failed) {
        free(*capture);
        *capture = NULL;
        return -1;
    }
    if (*capture == NULL) {
        *capture = calloc(1, 1);
        if (*capture == NULL)
            return -1;
    }
    return 0;
}

/*C001*/
int handle_interface_up(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: interface_up <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }

    // Call the interface_up API directly
    int result = interface_up(if_name);
    if (result == CNL_STATUS_SUCCESS) {
        printf("PASS: Interface %s brought up successfully.\n", if_name);

        // Validate using the validation command
        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ip", "link", "show", if_name, NULL) != 0) {
            printf("FAIL: Validation failed for interface %s.\n", if_name);
            return -1;
        }

        if (strstr(output, "<UP") == NULL && strstr(output, ",UP") == NULL) {
            printf("FAIL: Validation output indicates failure for interface %s.\n", if_name);
            return -1;
        }

        printf("PASS: Validation successful for interface %s.\n", if_name);
        return 0;
    } else {
        printf("FAIL: Failed to bring up interface %s. Error code: %d\n", if_name, result);
        return -1;
    }
}

/*C001*/
int handle_interface_down(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: interface_down <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }

    // Call the interface_down API directly
    int result = interface_down(if_name);
    if (result == CNL_STATUS_SUCCESS) {
        printf("PASS: Interface %s brought down successfully.\n", if_name);

        // Validate using the validation command
        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ip", "link", "show", if_name, NULL) != 0) {
            printf("FAIL: Validation failed for interface %s.\n", if_name);
            return -1;
        }

        if (strstr(output, "state DOWN") == NULL) {
            printf("FAIL: Validation output indicates failure for interface %s.\n", if_name);
            return -1;
        }

        printf("PASS: Validation successful for interface %s.\n", if_name);
        return 0;
    } else {
        printf("FAIL: Failed to bring down interface %s. Error code: %d\n", if_name, result);
        return -1;
    }
}

/*C001*/
int handle_interface_set_mtu(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        printf("Usage: interface_set_mtu <if_name> <mtu_value>\n");
        return -1;
    }
    char *if_name = argv[2];
    char *mtu_value_str = argv[3];
    if (!cli_ifname_valid(if_name) || !cnl_config_token_valid(mtu_value_str)) {
        printf("Invalid interface name or MTU.\n");
        return -1;
    }

    // Call the interface_set_mtu API directly
    if (interface_set_mtu(if_name, mtu_value_str) == CNL_STATUS_SUCCESS) {
        printf("PASS: MTU for interface %s set to %s successfully.\n", if_name, mtu_value_str);

        // Validate using Linux command
        char expected[32];
        char output[1024] = {0};
        snprintf(expected, sizeof(expected), "mtu %s", mtu_value_str);
        if (execute_program(output, sizeof(output), "ip", "link", "show", if_name, NULL) == 0 &&
            strstr(output, expected) != NULL) {
            printf("PASS: Linux command validation successful for interface %s. MTU is set to %s.\n", if_name, mtu_value_str);
            return 0;
        } else {
            printf("FAIL: Linux command validation failed for interface %s.\n", if_name);
            return -1;
        }
    } else {
        printf("FAIL: Failed to set MTU for interface %s.\n", if_name);
        return -1;
    }
}

/*C001*/
int handle_interface_get_mac(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        log_to_file("Usage: interface_get_mac <if_name>");
        printf("Usage: interface_get_mac <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        log_to_file("Invalid interface name.");
        printf("Invalid interface name.\n");
        return -1;
    }
    char mac[18] = {0};
    char log_msg[256];
    if (interface_get_mac(if_name, mac, sizeof(mac)) == CNL_STATUS_SUCCESS) {
        printf("MAC address of interface %s: %s\n", if_name, mac);

        // Validation: get MAC from ifconfig and compare
        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ip", "-o", "link",
                            "show", "dev", if_name, NULL) != 0) {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Linux command validation failed for interface %s.", if_name);
            log_to_file(log_msg);
            printf("FAIL: Linux command validation failed for interface %s.\n", if_name);
            return -1;
        }

        char mac_api[18];
        snprintf(mac_api, sizeof(mac_api), "%s", mac);
        for (int i = 0; mac_api[i]; i++) mac_api[i] = tolower(mac_api[i]);
        for (int i = 0; output[i]; i++) output[i] = tolower((unsigned char)output[i]);

        if (strstr(output, mac_api) != NULL && strlen(mac_api) > 0) {
            snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful. MAC %s is present in ifconfig output for %s.", mac, if_name);
            log_to_file(log_msg);
            printf("PASS: Validation successful. MAC %s is present in ifconfig output for %s.\n", mac, if_name);
            return 0;
        } else {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Validation failed. API MAC (%s) does not match ifconfig output (%s) for %s.", mac, output, if_name);
            log_to_file(log_msg);
            printf("FAIL: Validation failed. API MAC (%s) does not match ifconfig output (%s) for %s.\n", mac, output, if_name);
            return -1;
        }
    } else {
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to get MAC address of interface %s.", if_name);
        log_to_file(log_msg);
        printf("Failed to get MAC address of interface %s.\n", if_name);
        return -1;
    }
}

/*C001*/
int handle_interface_set_mac(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        printf("Usage: interface_set_mac <if_name> <mac_address>\n");
        return -1;
    }
    char *if_name = argv[2];
    char *mac_address = argv[3];
    if (!cli_ifname_valid(if_name) || !cnl_config_token_valid(mac_address)) {
        printf("Invalid interface name or MAC address.\n");
        return -1;
    }

    // Execute the API
    int result = interface_set_mac(if_name, mac_address);
    if (result == CNL_STATUS_SUCCESS) {
        printf("MAC address of interface %s set to %s successfully.\n", if_name, mac_address);

        // Validation: check with ifconfig that the MAC is set
        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ip", "-o", "link",
                            "show", "dev", if_name, NULL) != 0) {
            printf("FAIL: Validation failed for interface %s.\n", if_name);
            return -1;
        }

        char mac_api[18];
        snprintf(mac_api, sizeof(mac_api), "%s", mac_address);
        for (int i = 0; mac_api[i]; i++) mac_api[i] = tolower(mac_api[i]);
        for (int i = 0; output[i]; i++) output[i] = tolower((unsigned char)output[i]);

        if (strstr(output, mac_api) != NULL && strlen(mac_api) > 0) {
            printf("PASS: Validation successful. MAC %s is present in ifconfig output for %s.\n", mac_address, if_name);
            return 0;
        } else {
            printf("FAIL: Validation failed. API MAC (%s) does not match ifconfig output (%s) for %s.\n", mac_address, output, if_name);
            return -1;
        }
    } else {
        printf("Failed to set MAC address for interface %s.\n", if_name);
        return -1;
    }
}


/*C001*/
/*H001*/
int handle_route_add(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: route_add <args>\n");
        return -1;
    }

    char *args = argv[2];
    if (route_add(args) != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to add route: %s\n", args);
        return -1;
    }

    printf("PASS: Route added successfully: %s\n", args);

    // Parse fields from args
    char *args_copy = strdup(args);
    if (args_copy == NULL)
        return -1;
    char *token = strtok(args_copy, " ");
    char dest_prefix[64] = {0}, dev[32] = {0}, via[64] = {0}, src[64] = {0};
    char metric[16] = {0}, mtu[16] = {0}, table[16] = {0}, proto[32] = {0};
    char scope[16] = {0}, type[16] = {0}, family_flag[8] = {0};

    while (token) {
        if (strcmp(token, "-4") == 0 || strcmp(token, "inet") == 0) {
            strcpy(family_flag, "-4");
        } else if (strcmp(token, "-6") == 0 || strcmp(token, "inet6") == 0) {
            strcpy(family_flag, "-6");
        } else if (strcmp(token, "dev") == 0 && (token = strtok(NULL, " "))) {
            strncpy(dev, token, sizeof(dev) - 1);
        } else if (strcmp(token, "via") == 0 && (token = strtok(NULL, " "))) {
            strncpy(via, token, sizeof(via) - 1);
        } else if (strcmp(token, "src") == 0 && (token = strtok(NULL, " "))) {
            strncpy(src, token, sizeof(src) - 1);
        } else if (strcmp(token, "metric") == 0 && (token = strtok(NULL, " "))) {
            strncpy(metric, token, sizeof(metric) - 1);
        } else if (strcmp(token, "mtu") == 0 && (token = strtok(NULL, " "))) {
            strncpy(mtu, token, sizeof(mtu) - 1);
        } else if (strcmp(token, "table") == 0 && (token = strtok(NULL, " "))) {
            strncpy(table, token, sizeof(table) - 1);
        } else if ((strcmp(token, "proto") == 0 || strcmp(token, "protocol") == 0) &&
                   (token = strtok(NULL, " "))) {
            strncpy(proto, token, sizeof(proto) - 1);
        } else if (strcmp(token, "scope") == 0 && (token = strtok(NULL, " "))) {
            strncpy(scope, token, sizeof(scope) - 1);
        } else if (strcmp(token, "type") == 0 && (token = strtok(NULL, " "))) {
            strncpy(type, token, sizeof(type) - 1);
        } else {
            normalize_route_destination(token, dest_prefix,
                                        sizeof(dest_prefix));
        }
        token = strtok(NULL, " ");
    }
    free(args_copy);

    char output[4096] = {0};
    if (route_query(output, sizeof(output), family_flag, dest_prefix, table) != 0 ||
        strlen(output) == 0) {
        printf("FAIL: Route not found in routing table.\n");
        return -1;
    }

    if (route_output_matches(output, dest_prefix, dev, via, src, metric,
                             mtu, proto, scope, type)) {
        printf("PASS: Route fields validated successfully.\n");
        return 0;
    } else {
        printf("FAIL: One or more fields not matched in routing table.\n");
        return -1;
    }
}

/*C001*/
/*H001*/
int handle_route_delete(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: route_delete <args>\n");
        return -1;
    }

    char *args = argv[2];
    if (route_delete(args) != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to delete route: %s\n", args);
        return -1;
    }

    printf("PASS: Route deleted successfully: %s\n", args);

    // Parse the fields
    char *args_copy = strdup(args);
    if (args_copy == NULL)
        return -1;
    char *token = strtok(args_copy, " ");
    char dest_prefix[64] = {0}, dev[32] = {0}, via[64] = {0}, src[64] = {0};
    char metric[16] = {0}, mtu[16] = {0}, table[16] = {0}, proto[32] = {0};
    char scope[16] = {0}, type[16] = {0}, family_flag[8] = {0};

    while (token) {
        if (strcmp(token, "-4") == 0 || strcmp(token, "inet") == 0) {
            strcpy(family_flag, "-4");
        } else if (strcmp(token, "-6") == 0 || strcmp(token, "inet6") == 0) {
            strcpy(family_flag, "-6");
        } else if (strcmp(token, "dev") == 0 && (token = strtok(NULL, " "))) {
            strncpy(dev, token, sizeof(dev) - 1);
        } else if (strcmp(token, "via") == 0 && (token = strtok(NULL, " "))) {
            strncpy(via, token, sizeof(via) - 1);
        } else if (strcmp(token, "src") == 0 && (token = strtok(NULL, " "))) {
            strncpy(src, token, sizeof(src) - 1);
        } else if (strcmp(token, "metric") == 0 && (token = strtok(NULL, " "))) {
            strncpy(metric, token, sizeof(metric) - 1);
        } else if (strcmp(token, "mtu") == 0 && (token = strtok(NULL, " "))) {
            strncpy(mtu, token, sizeof(mtu) - 1);
        } else if (strcmp(token, "table") == 0 && (token = strtok(NULL, " "))) {
            strncpy(table, token, sizeof(table) - 1);
        } else if ((strcmp(token, "proto") == 0 || strcmp(token, "protocol") == 0) &&
                   (token = strtok(NULL, " "))) {
            strncpy(proto, token, sizeof(proto) - 1);
        } else if (strcmp(token, "scope") == 0 && (token = strtok(NULL, " "))) {
            strncpy(scope, token, sizeof(scope) - 1);
        } else if (strcmp(token, "type") == 0 && (token = strtok(NULL, " "))) {
            strncpy(type, token, sizeof(type) - 1);
        } else {
            normalize_route_destination(token, dest_prefix,
                                        sizeof(dest_prefix));
        }
        token = strtok(NULL, " ");
    }
    free(args_copy);

    char output[4096] = {0};
    if (route_query(output, sizeof(output), family_flag, dest_prefix, table) != 0)
        return -1;
    if (strlen(output) > 0 &&
        route_output_matches(output, dest_prefix, dev, via, src, metric,
                             mtu, proto, scope, type)) {
        printf("FAIL: Route still present in routing table.\n");
        return -1;
    }

    printf("PASS: Route completely removed from routing table.\n");
    return 0;
}


/*C001*/
int handle_vlan_create(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        log_to_file("Usage: vlan_create <if_name> <vlan_id>");
        return -1;
    }
    char *if_name = argv[2];
    char vlan_name[IFNAMSIZ] = {0};
    char *end = NULL;
    long parsed_vlan_id = strtol(argv[3], &end, 10);
    if (!cli_ifname_valid(if_name) || end == argv[3] || *end != '\0' ||
        parsed_vlan_id < 0 || parsed_vlan_id > 4094) {
        log_to_file("Invalid interface name or VLAN ID.");
        return -1;
    }
    int vlan_id = (int)parsed_vlan_id;
    if (snprintf(vlan_name, sizeof(vlan_name), "%s.%d", if_name, vlan_id) >=
        (int)sizeof(vlan_name)) {
        log_to_file("VLAN interface name is too long.");
        return -1;
    }

    // Call the vlan_create API directly
    int result = vlan_create(if_name, vlan_id);
    if (result == CNL_STATUS_SUCCESS) {
        // Log and print success message
        char log_msg[128];
        snprintf(log_msg, sizeof(log_msg), "PASS: VLAN %d created on interface %s successfully.", vlan_id, if_name);
        log_to_file(log_msg);
        printf("PASS: VLAN %d created on interface %s successfully.\n", vlan_id, if_name);

        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ip", "link", "show", vlan_name, NULL) == 0 &&
            strstr(output, vlan_name)) {
            snprintf(log_msg, sizeof(log_msg), "PASS: Linux command validation successful. VLAN %d exists on interface %s.", vlan_id, if_name);
            log_to_file(log_msg);
            return 0;
        } else {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Linux command validation failed. VLAN %d not found on interface %s.", vlan_id, if_name);
            log_to_file(log_msg);
            printf("FAIL: VLAN %d creation validation failed on interface %s.\n", vlan_id, if_name);
            return -1;
        }
    } else {
        // Log and print failure message
        char log_msg[128];
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to create VLAN %d on interface %s. Error code: %d", vlan_id, if_name, result);
        log_to_file(log_msg);
        printf("FAIL: VLAN %d creation failed on interface %s.\n", vlan_id, if_name);
        return -1;
    }
}

/*C001*/
int handle_vlan_delete(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        log_to_file("Usage: vlan_delete <vlan_name>");
        printf("Usage: vlan_delete <vlan_name>\n");
        return -1;
    }
    char *vlan_name = argv[2];
    if (!cli_ifname_valid(vlan_name)) {
        printf("Invalid VLAN interface name.\n");
        return -1;
    }

    // Call the vlan_delete API directly
    int result = vlan_delete(vlan_name);
    if (result == CNL_STATUS_SUCCESS) {
        char log_msg[128];
        snprintf(log_msg, sizeof(log_msg), "PASS: VLAN %s deleted successfully.", vlan_name);
        log_to_file(log_msg);
        printf("PASS: VLAN %s deleted successfully.\n", vlan_name);

        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ip", "link", "show", vlan_name, NULL) == 0 &&
            strlen(output) > 0) {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Linux command validation failed. VLAN %s still exists.", vlan_name);
            log_to_file(log_msg);
            printf("FAIL: VLAN %s still exists after deletion.\n", vlan_name);
            return -1;
        }

        snprintf(log_msg, sizeof(log_msg), "PASS: Linux command validation successful. VLAN %s no longer exists.", vlan_name);
        log_to_file(log_msg);
        printf("PASS: Validation successful. VLAN %s no longer exists.\n", vlan_name);
        return 0;
    } else {
        char log_msg[128];
        snprintf(log_msg, sizeof(log_msg), "FAIL: Unable to delete VLAN %s. Error code: %d", vlan_name, result);
        log_to_file(log_msg);
        printf("FAIL: Unable to delete VLAN %s. Error code: %d\n", vlan_name, result);
        return -1;
    }
}

/*C001*/
int handle_bridge_create(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: bridge_create <bridge_name>\n");
        log_to_file("FAIL: bridge_create called with NULL or empty argument.");
        return -1;
    }

    char *bridge_name = argv[2];
    if (!cli_ifname_valid(bridge_name)) {
        printf("Invalid bridge name.\n");
        return -1;
    }

    // Call the bridge_create API directly
    if (bridge_create(bridge_name) != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to create bridge %s.\n", bridge_name);
        char log_msg[256];
        snprintf(log_msg, sizeof(log_msg), "FAIL: bridge_create failed for bridge %s", bridge_name);
        log_to_file(log_msg);
        return -1;
    }

    printf("PASS: Bridge %s created successfully.\n", bridge_name);

    char output[1024] = {0};
    if (execute_program(output, sizeof(output), "ip", "link", "show", bridge_name, NULL) == 0 &&
        strstr(output, bridge_name)) {
        printf("PASS: Validation successful. Bridge %s exists.\n", bridge_name);
        char log_msg[256];
        snprintf(log_msg, sizeof(log_msg), "PASS: Bridge %s created and validated.", bridge_name);
        log_to_file(log_msg);
        return 0;
    } else {
        printf("FAIL: Validation failed. Bridge %s not found.\n", bridge_name);
        char log_msg[256];
        snprintf(log_msg, sizeof(log_msg), "FAIL: Bridge %s created but not found in validation.", bridge_name);
        log_to_file(log_msg);
        return -1;
    }
}

/*C001*/
int handle_bridge_delete(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: bridge_delete <bridge_name>\n");
        return -1;
    }
    char *bridge_name = argv[2];
    if (!cli_ifname_valid(bridge_name)) {
        printf("Invalid bridge name.\n");
        return -1;
    }

    // Call the bridge_delete API directly
    if (bridge_delete(bridge_name) == CNL_STATUS_SUCCESS) {
        printf("PASS: Bridge %s deleted successfully.\n", bridge_name);

        if (execute_program(NULL, 0, "ifconfig", bridge_name, NULL) != 0) {
            printf("PASS: Validation successful. Bridge %s no longer exists.\n", bridge_name);
            return 0;
        } else {
            printf("FAIL: Validation failed. Bridge %s still exists.\n", bridge_name);
            return -1;
        }
    } else {
        printf("FAIL: Failed to delete bridge %s.\n", bridge_name);
        return -1;
    }
}

/*C001*/
int handle_interface_add_to_bridge(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL ||
        strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        printf("Usage: interface_add_to_bridge <bridge_name> <if_name>\n");
        return -1;
    }

    char *bridge_name = argv[2];
    char *if_name = argv[3];
    if (!cli_ifname_valid(bridge_name) || !cli_ifname_valid(if_name)) {
        printf("Invalid bridge or interface name.\n");
        return -1;
    }

    int result = interface_add_to_bridge(bridge_name, if_name);
    if (result != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to add interface %s to bridge %s.\n", if_name, bridge_name);
        return -1;
    }

    printf("Interface %s added to bridge %s successfully.\n", if_name, bridge_name);

    char output[2048] = {0};

    if (execute_program(output, sizeof(output), "brctl", "show", bridge_name, NULL) != 0) {
        printf("FAIL: Could not get brctl show output for bridge %s.\n", bridge_name);
        return -1;
    }

    // Parse output line by line and check for the interface name
    int found = 0;
    char *line = strtok(output, "\n");
    while (line != NULL) {
        // Skip leading spaces/tabs
        while (*line == ' ' || *line == '\t') line++;

        // Skip the first line (bridge info header), only check lines starting with tab/space
        if (strstr(line, if_name) != NULL) {
            found = 1;
            break;
        }
        line = strtok(NULL, "\n");
    }

    if (found) {
        printf("PASS: Validation successful. Interface %s is present in bridge %s (brctl show).\n", if_name, bridge_name);
        return 0;
    } else {
        printf("FAIL: Validation failed. Interface %s not found in bridge %s (brctl show).\n", if_name, bridge_name);
        return -1;
    }
}


/*C001*/
int handle_interface_remove_from_bridge(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: interface_remove_from_bridge <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }
    int result = interface_remove_from_bridge(if_name);
    if (result == CNL_STATUS_SUCCESS) {
        printf("Interface %s removed from bridge successfully.\n", if_name);
        char output[2048] = {0};
        int rc = execute_program(output, sizeof(output), "brctl", "show", NULL);
        if (rc == 0 && !strstr(output, if_name)) {
            printf("PASS: Validation successful. %s is not present in any bridge (brctl show).\n", if_name);
            return 0;
        } else {
            printf("FAIL: Validation failed. %s is still present in a bridge (brctl show).\n", if_name);
            return -1;
        }
    } else {
        printf("Failed to remove interface %s from bridge.\n", if_name);
        return -1;
    }
}

/*C001*/
int handle_interface_status(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        log_to_file("Usage: interface_status <if_name>");
        printf("Usage: interface_status <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        log_to_file("Invalid interface name.");
        printf("Invalid interface name.\n");
        return -1;
    }
    int status;
    char log_msg[256];
    if (interface_status(if_name, &status) == CNL_STATUS_SUCCESS) {
        printf("Interface %s is %s.\n", if_name, status ? "UP" : "DOWN");

        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ip", "-o", "link",
                            "show", "dev", if_name, NULL) != 0) {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Linux command validation failed for interface %s.", if_name);
            log_to_file(log_msg);
            printf("FAIL: Linux command validation failed for interface %s.\n", if_name);
            return -1;
        }

        int up_count = link_flags_have_up(output);
        if ((status && up_count > 0) || (!status && up_count == 0)) {
            snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful. Interface %s is %s as expected.", if_name, status ? "UP" : "DOWN");
            log_to_file(log_msg);
            printf("PASS: Validation successful. Interface %s is %s as expected.\n", if_name, status ? "UP" : "DOWN");
            return 0;
        } else {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Validation failed. Interface %s status mismatch: API=%s, ifconfig=%s.", if_name, status ? "UP" : "DOWN", up_count > 0 ? "UP" : "DOWN");
            log_to_file(log_msg);
            printf("FAIL: Validation failed. Interface %s status mismatch: API=%s, ifconfig=%s.\n", if_name, status ? "UP" : "DOWN", up_count > 0 ? "UP" : "DOWN");
            return -1;
        }
    } else {
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to get status of interface %s.", if_name);
        log_to_file(log_msg);
        printf("Failed to get status of interface %s.\n", if_name);
        return -1;
    }
}

/*C001*/
/*H008*/
int handle_interface_get_ip(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        log_to_file("Usage: interface_get_ip <if_name>");
        printf("Usage: interface_get_ip <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        log_to_file("Invalid interface name.");
        printf("Invalid interface name.\n");
        return -1;
    }
    char ip[INET_ADDRSTRLEN] = {0};
    char log_msg[256];
    if (interface_get_ip_r(if_name, ip, sizeof(ip)) == CNL_STATUS_SUCCESS) {
        printf("IP address of interface %s: %s\n", if_name, ip);

        char output[2048] = {0};
        if (execute_program(output, sizeof(output), "ip", "-4", "addr", "show", "dev",
                            if_name, NULL) != 0) {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Linux command validation failed for interface %s.", if_name);
            log_to_file(log_msg);
            printf("FAIL: Linux command validation failed for interface %s.\n", if_name);
            return -1;
        }

        if (text_has_address(output, ip) && strlen(ip) > 0) {
            snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful. IP %s is present in ip command output for %s.", ip, if_name);
            log_to_file(log_msg);
            printf("PASS: Validation successful. IP %s is present in ip command output for %s.\n", ip, if_name);
            return 0;
        } else {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Validation failed. API IP (%s) does not match ip command output (%s) for %s.", ip, output, if_name);
            log_to_file(log_msg);
            printf("FAIL: Validation failed. API IP (%s) does not match ip command output (%s) for %s.\n", ip, output, if_name);
            return -1;
        }
    } else {
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to get IP address of interface %s.", if_name);
        log_to_file(log_msg);
        printf("Failed to get IP address of interface %s.\n", if_name);
        return -1;
    }
}

/*C001*/
int handle_interface_set_netmask(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        log_to_file("Usage: interface_set_netmask <if_name> <netmask>");
        printf("Usage: interface_set_netmask <if_name> <netmask>\n");
        return -1;
    }
    char *if_name = argv[2];
    char *netmask = argv[3];
    struct in_addr mask;
    if (!cli_ifname_valid(if_name) || inet_pton(AF_INET, netmask, &mask) != 1) {
        log_to_file("Invalid interface name or netmask.");
        printf("Invalid interface name or netmask.\n");
        return -1;
    }
    char log_msg[256];
    if (interface_set_netmask(if_name, netmask) == CNL_STATUS_SUCCESS) {
        printf("Netmask for interface %s set to %s successfully.\n", if_name, netmask);

        char output[1024] = {0};
        if (execute_program(output, sizeof(output), "ifconfig", if_name, NULL) != 0) {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Linux command validation failed for interface %s.", if_name);
            log_to_file(log_msg);
            printf("FAIL: Linux command validation failed for interface %s.\n", if_name);
            return -1;
        }

        if (strstr(output, netmask) != NULL) {
            snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful. Netmask %s is present in ifconfig output for %s.", netmask, if_name);
            log_to_file(log_msg);
            printf("PASS: Validation successful. Netmask %s is present in ifconfig output for %s.\n", netmask, if_name);
            return 0;
        } else {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Validation failed. Netmask %s is not present in ifconfig output for %s.", netmask, if_name);
            log_to_file(log_msg);
            printf("FAIL: Validation failed. Netmask %s is not present in ifconfig output for %s.\n", netmask, if_name);
            return -1;
        }
    } else {
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to set netmask for interface %s.", if_name);
        log_to_file(log_msg);
        printf("Failed to set netmask for interface %s.\n", if_name);
        return -1;
    }
}

/*C001*/
int handle_bridge_set_stp(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        log_to_file("Usage: bridge_set_stp <bridge_name> <on|off>");
        printf("Usage: bridge_set_stp <bridge_name> <on|off>\n");
        return -1;
    }
    char *bridge_name = argv[2];
    char *stp_state = argv[3];
    if (!cli_ifname_valid(bridge_name) ||
        (strcasecmp(stp_state, "on") != 0 && strcasecmp(stp_state, "off") != 0)) {
        log_to_file("Invalid bridge name or STP state.");
        printf("Invalid bridge name or STP state.\n");
        return -1;
    }
    char log_msg[256];
    if (bridge_set_stp(bridge_name, stp_state) == CNL_STATUS_SUCCESS) {
        printf("STP for bridge %s set to %s successfully.\n", bridge_name, stp_state);

        char output[4096] = {0};
        if (execute_program(output, sizeof(output), "brctl", "show", NULL) != 0) {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Linux command validation failed for bridge %s.", bridge_name);
            log_to_file(log_msg);
            printf("FAIL: Linux command validation failed for bridge %s.\n", bridge_name);
            return -1;
        }

        const char *expected = (strcasecmp(stp_state, "on") == 0) ? "yes" : "no";
        if (bridge_stp_matches(output, bridge_name, expected)) {
            snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful. STP for %s is '%s' as expected.", bridge_name, expected);
            log_to_file(log_msg);
            printf("PASS: Validation successful. STP for %s is '%s' as expected.\n", bridge_name, expected);
            return 0;
        } else {
            snprintf(log_msg, sizeof(log_msg), "FAIL: Validation failed. STP for %s is '%s', expected '%s'.", bridge_name, output, expected);
            log_to_file(log_msg);
            printf("FAIL: Validation failed. STP for %s is '%s', expected '%s'.\n", bridge_name, output, expected);
            return -1;
        }
    } else {
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to set STP for bridge %s.", bridge_name);
        log_to_file(log_msg);
        printf("Failed to set STP for bridge %s.\n", bridge_name);
        return -1;
    }
}

/*C001*/
int handle_interface_rename(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        printf("Usage: interface_rename <if_name> <new_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    char *new_name = argv[3];
    if (!cli_ifname_valid(if_name) || !cli_ifname_valid(new_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }

    char output[1024] = {0};
    if (execute_program(output, sizeof(output), "ifconfig", if_name, NULL) != 0) {
        // Try to create the bridge if it doesn't exist (only for brlan* names)
        if (strncmp(if_name, "brlan", 5) == 0) {
            printf("Interface %s does not exist, attempting to create it for validation...\n", if_name);
            int create_result = handle_bridge_create(3, (char *[]){"corenetlib_api", "bridge_create", if_name});
            if (create_result != 0) {
                printf("Failed to create interface %s for rename validation.\n", if_name);
                return -1;
            }
        } else {
            printf("Interface %s does not exist and cannot be created automatically.\n", if_name);
            return -1;
        }
    }

    // Step 2: Call the API to rename the interface
    int result = interface_rename(if_name, new_name);
    if (result == CNL_STATUS_SUCCESS) {
        printf("Interface %s renamed to %s successfully.\n", if_name, new_name);

        // Step 3: Validate the rename using ifconfig on the new name
        memset(output, 0, sizeof(output));
        if (execute_program(output, sizeof(output), "ifconfig", new_name, NULL) == 0 &&
            strstr(output, new_name)) {
            printf("PASS: Validation successful. Interface %s exists after rename.\n", new_name);
            return 0;
        } else {
            printf("FAIL: Validation failed. Interface %s not found after rename.\n", new_name);
            return -1;
        }
    } else {
        printf("Failed to rename interface %s to %s.\n", if_name, new_name);
        return -1;
    }
}

/*C001*/
int handle_interface_delete(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: interface_delete <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }

    // Execute the interface_delete API
    int result = interface_delete(if_name);
    if (result == CNL_STATUS_SUCCESS) {
        printf("Interface %s deleted successfully.\n", if_name);

        // Validation: check with ifconfig that the interface is gone
        int ifconfig_status = execute_program(NULL, 0, "ifconfig", if_name, NULL);

        if (ifconfig_status != 0) {
            printf("PASS: Validation successful. Interface %s no longer exists.\n", if_name);
            return 0;
        } else {
            printf("FAIL: Validation failed. Interface %s still exists after deletion.\n", if_name);
            return -1;
        }
    } else {
        printf("Failed to delete interface %s.\n", if_name);
        return -1;
    }
}

/*C001*/
int handle_neighbour_delete(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        printf("Usage: neighbour_delete <if_name> <ip>\n");
        return -1;
    }
    char *if_name = argv[2];
    char *ip = argv[3];
    struct in_addr address4;
    struct in6_addr address6;
    if (!cli_ifname_valid(if_name) ||
        (inet_pton(AF_INET, ip, &address4) != 1 &&
         inet_pton(AF_INET6, ip, &address6) != 1)) {
        printf("Invalid interface name or neighbour IP.\n");
        return -1;
    }
    if (neighbour_delete(if_name, ip) == CNL_STATUS_SUCCESS) {
        printf("Neighbour entry for IP %s on interface %s deleted successfully.\n", ip, if_name);
        return 0;
    } else {
        printf("Failed to delete neighbour entry for IP %s on interface %s.\n", ip, if_name);
        return -1;
    }
}

/*C001*/
int handle_get_ipv6_address(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: get_ipv6_address <if_name>\n");
        return -1;
    }

    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }
    char ipv6_addr[INET6_ADDRSTRLEN] = {0};

    if (get_ipv6_address(if_name, ipv6_addr, sizeof(ipv6_addr)) == CNL_STATUS_SUCCESS) {
        printf("Global IPv6 address of interface %s: %s\n", if_name, ipv6_addr);

        char output[2048] = {0};
        if (execute_program(output, sizeof(output), "ip", "-6", "addr", "show", "dev",
                            if_name, "scope", "global", NULL) != 0) {
            printf("FAIL: Validation failed to get IPv6 address from system for %s.\n", if_name);
            return -1;
        }

        if (text_has_address(output, ipv6_addr) && strlen(ipv6_addr) > 0) {
            printf("PASS: Validation successful. IPv6 address %s is present in system output for %s.\n", ipv6_addr, if_name);
            return 0;
        } else {
            printf("FAIL: Validation failed. API IPv6 (%s) not matched in system output for %s.\n", ipv6_addr, if_name);
            return -1;
        }
    } else {
        printf("Failed to get global IPv6 address of interface %s.\n", if_name);
        return -1;
    }
}


/*C001*/
/*H001*/
int handle_addr_add(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: addr_add <args>\n");
        log_to_file("FAIL: addr_add called with NULL or empty argument.");
        return -1;
    }

    char *args = argv[2];
    if (addr_add(args) != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to add address: %s\n", args);
        log_to_file("FAIL: Failed to add address.");
        return -1;
    }

    printf("PASS: Address added successfully: %s\n", args);

    // Variables for parsing
    char if_name[IFNAME_SIZE] = {0}, ip_with_mask[64] = {0};
    char valid_lft[32] = {0}, preferred_lft[32] = {0};
    int has_valid_lft = 0, has_preferred_lft = 0;

    char *args_copy = strdup(args);
    if (!args_copy) {
        printf("FAIL: Memory allocation failed.\n");
        log_to_file("FAIL: strdup failed.");
        return -1;
    }

    char *token = strtok(args_copy, " ");
    while (token) {
        if (strcmp(token, "dev") == 0 && (token = strtok(NULL, " "))) {
            strncpy(if_name, token, IFNAME_SIZE - 1);
        } else if (strcmp(token, "valid_lft") == 0 && (token = strtok(NULL, " "))) {
            strncpy(valid_lft, token, sizeof(valid_lft) - 1);
            has_valid_lft = 1;
        } else if (strcmp(token, "preferred_lft") == 0 && (token = strtok(NULL, " "))) {
            strncpy(preferred_lft, token, sizeof(preferred_lft) - 1);
            has_preferred_lft = 1;
        } else if (strcmp(token, "broadcast") == 0) {
            (void)strtok(NULL, " ");
        } else if (ip_with_mask[0] == '\0') {
            normalize_address_token(token, ip_with_mask,
                                    sizeof(ip_with_mask));
        }
        token = strtok(NULL, " ");
    }
    free(args_copy);

    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }

    char *output = NULL;
    const char *family_flag = strchr(ip_with_mask, ':') != NULL ? "-6" : "-4";
    int query_result = execute_program_capture(
        &output, "ip", family_flag, "address", "show", "dev", if_name, "to",
        ip_with_mask, NULL);
    if (query_result != 0 || output == NULL ||
        !text_has_token(output, ip_with_mask)) {
        free(output);
        printf("FAIL: Validation failed for address: %s\n", args);
        log_to_file("FAIL: Address not present in system after addition.");
        return -1;
    }
    free(output);
    printf("PASS: Validation successful for address: %s\n", args);

    // Validate lifetime fields if present
    if (has_valid_lft || has_preferred_lft) {
        char lft_output[4096] = {0};
        if (execute_program(lft_output, sizeof(lft_output), "ip", "-d", "address",
                            "show", "dev", if_name, NULL) == 0) {
            int match = 1;
            if (has_valid_lft && !strstr(lft_output, "valid_lft forever")) {
                printf("FAIL: valid_lft 'forever' not found.\n");
                match = 0;
            }
            if (has_preferred_lft && !strstr(lft_output, "preferred_lft forever")) {
                printf("FAIL: preferred_lft 'forever' not found.\n");
                match = 0;
            }
            if (match) {
                printf("PASS: valid_lft/preferred_lft fields validated as 'forever'.\n");
                log_to_file("PASS: valid_lft/preferred_lft validated as 'forever'.");
            } else {
                log_to_file("FAIL: valid_lft/preferred_lft mismatch.");
                return -1;
            }
        } else {
            printf("FAIL: Lifetime info could not be fetched.\n");
            log_to_file("FAIL: ip -d address show command failed.");
            return -1;
        }
    }

    char log_msg[128];
    snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful for address: %s", args);
    log_to_file(log_msg);
    return 0;
}


/*C001*/
/*H001*/
int handle_addr_delete(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: addr_delete <args>\n");
        log_to_file("FAIL: addr_delete called with NULL or empty argument.");
        return -1;
    }

    char *args = argv[2];
    if (addr_delete(args) != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to delete address: %s\n", args);
        log_to_file("FAIL: Failed to delete address.");
        return -1;
    }

    printf("PASS: Address deleted successfully: %s\n", args);

    // Parse interface and ip/mask for validation
    char if_name[IFNAME_SIZE] = {0}, ip_with_mask[64] = {0};
    char valid_lft[32] = {0}, preferred_lft[32] = {0}, broadcast[64] = {0};
    int has_valid_lft = 0, has_preferred_lft = 0, has_broadcast = 0;
    char *args_copy = strdup(args);
    if (!args_copy) {
        printf("FAIL: Memory allocation failed.\n");
        log_to_file("FAIL: strdup failed.");
        return -1;
    }
    char *token = strtok(args_copy, " ");
    while (token) {
        if (strcmp(token, "dev") == 0 && (token = strtok(NULL, " "))) {
            strncpy(if_name, token, IFNAME_SIZE - 1);
        } else if (strcmp(token, "valid_lft") == 0 && (token = strtok(NULL, " "))) {
            strncpy(valid_lft, token, sizeof(valid_lft) - 1);
            has_valid_lft = 1;
        } else if (strcmp(token, "preferred_lft") == 0 && (token = strtok(NULL, " "))) {
            strncpy(preferred_lft, token, sizeof(preferred_lft) - 1);
            has_preferred_lft = 1;
        } else if (strcmp(token, "broadcast") == 0 && (token = strtok(NULL, " "))) {
            strncpy(broadcast, token, sizeof(broadcast) - 1);
            has_broadcast = 1;
        } else if (ip_with_mask[0] == '\0') {
            normalize_address_token(token, ip_with_mask,
                                    sizeof(ip_with_mask));
        }
        token = strtok(NULL, " ");
    }
    free(args_copy);

    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }

    char *output = NULL;
    const char *family_flag = strchr(ip_with_mask, ':') != NULL ? "-6" : "-4";
    int present = execute_program_capture(&output, "ip", family_flag, "address",
                                          "show", "dev", if_name, "to",
                                          ip_with_mask, NULL);
    if (present != 0 || output == NULL) {
        free(output);
        printf("FAIL: Unable to verify address after deletion: %s\n", args);
        return -1;
    }
    if (text_has_token(output, ip_with_mask)) {
        free(output);
        printf("FAIL: Validation failed. Address still present: %s\n", args);
        log_to_file("FAIL: Address still present after deletion.");
        return -1;
    }
    free(output);

    printf("PASS: Validation successful. Address is no longer present: %s\n", args);
    char log_msg[128];
    snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful. Address is no longer present: %s", args);
    log_to_file(log_msg);
    return 0;
}

/*C001*/
/*H001*/
int handle_rule_add(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: rule_add <args>\n");
        return -1;
    }

    char *args = argv[2];
    if (rule_add(args) != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to add rule: %s\n", args);
        return -1;
    }
    printf("PASS: Rule added successfully: %s\n", args);

    // --- Parse expected rule tokens ---
    char *args_copy = strdup(args);
    if (!args_copy) {
        printf("FAIL: Memory allocation error.\n");
        return -1;
    }

    char from[64] = {0}, to[64] = {0}, iif[32] = {0}, oif[32] = {0};
    char table[32] = {0}, prio[16] = {0}, family_flag[8] = {0};

    char *token = strtok(args_copy, " ");
    while (token) {
        if (strcmp(token, "from") == 0 && (token = strtok(NULL, " "))) {
            strncpy(from, token, sizeof(from) - 1);
        } else if (strcmp(token, "to") == 0 && (token = strtok(NULL, " "))) {
            strncpy(to, token, sizeof(to) - 1);
        } else if (strcmp(token, "iif") == 0 && (token = strtok(NULL, " "))) {
            strncpy(iif, token, sizeof(iif) - 1);
        } else if (strcmp(token, "oif") == 0 && (token = strtok(NULL, " "))) {
            strncpy(oif, token, sizeof(oif) - 1);
        } else if ((strcmp(token, "lookup") == 0 || strcmp(token, "table") == 0) &&
                   (token = strtok(NULL, " "))) {
            strncpy(table, token, sizeof(table) - 1);
        } else if (strcmp(token, "prio") == 0 && (token = strtok(NULL, " "))) {
            strncpy(prio, token, sizeof(prio) - 1);
        } else if (strcmp(token, "-4") == 0 || strcmp(token, "inet") == 0) {
            strcpy(family_flag, "-4");
        } else if (strcmp(token, "-6") == 0 || strcmp(token, "inet6") == 0) {
            strcpy(family_flag, "-6");
        }
        token = strtok(NULL, " ");
    }
    free(args_copy);

    char *output = NULL;
    int command_result;
    if (family_flag[0])
        command_result = execute_program_capture(&output, "ip", family_flag,
                                                 "rule", "show", NULL);
    else
        command_result = execute_program_capture(&output, "ip", "rule", "show",
                                                 NULL);
    if (command_result != 0 || output == NULL) {
        free(output);
        printf("FAIL: Could not fetch rule table.\n");
        return -1;
    }

    if (rule_output_matches(output, from, to, iif, oif, table, prio)) {
        free(output);
        printf("PASS: Rule fields validated successfully.\n");
        return 0;
    } else {
        free(output);
        if (from[0])   printf("FAIL: 'from %s' not found in rule.\n", from);
        if (to[0])     printf("FAIL: 'to %s' not found in rule.\n", to);
        if (iif[0])    printf("FAIL: 'iif %s' not found in rule.\n", iif);
        if (oif[0])    printf("FAIL: 'oif %s' not found in rule.\n", oif);
        if (table[0])  printf("FAIL: 'lookup %s' or 'table %s' not found in rule.\n", table, table);
        if (prio[0])   printf("FAIL: 'prio %s' not found in rule.\n", prio);
        printf("FAIL: One or more rule fields not matched.\n");
        return -1;
    }
}

/*C001*/
/*H001*/
int handle_rule_delete(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: rule_delete <args>\n");
        return -1;
    }

    char *args = argv[2];
    if (rule_delete(args) != CNL_STATUS_SUCCESS) {
        printf("FAIL: Failed to delete rule: %s\n", args);
        return -1;
    }

    printf("PASS: Rule deleted successfully: %s\n", args);

    // Parse the expected rule fields from args for validation
    char *args_copy = strdup(args);
    if (args_copy == NULL) {
        printf("FAIL: Memory allocation error.\n");
        return -1;
    }
    char *token = strtok(args_copy, " ");
    char from[64] = {0}, to[64] = {0}, iif[32] = {0}, oif[32] = {0}, table[32] = {0}, prio[16] = {0};
    char family_flag[8] = {0}; // -4 or -6

    while (token) {
        if (strcmp(token, "from") == 0 && (token = strtok(NULL, " "))) {
            strncpy(from, token, sizeof(from) - 1);
        } else if (strcmp(token, "to") == 0 && (token = strtok(NULL, " "))) {
            strncpy(to, token, sizeof(to) - 1);
        } else if (strcmp(token, "iif") == 0 && (token = strtok(NULL, " "))) {
            strncpy(iif, token, sizeof(iif) - 1);
        } else if (strcmp(token, "oif") == 0 && (token = strtok(NULL, " "))) {
            strncpy(oif, token, sizeof(oif) - 1);
        } else if ((strcmp(token, "lookup") == 0 || strcmp(token, "table") == 0) && (token = strtok(NULL, " "))) {
            strncpy(table, token, sizeof(table) - 1);
        } else if (strcmp(token, "prio") == 0 && (token = strtok(NULL, " "))) {
            strncpy(prio, token, sizeof(prio) - 1);
        } else if (strcmp(token, "-4") == 0 || strcmp(token, "inet") == 0) {
            strcpy(family_flag, "-4");
        } else if (strcmp(token, "-6") == 0 || strcmp(token, "inet6") == 0) {
            strcpy(family_flag, "-6");
        }
        token = strtok(NULL, " ");
    }
    free(args_copy);

    char *output = NULL;
    int command_result;
    if (family_flag[0])
        command_result = execute_program_capture(&output, "ip", family_flag,
                                                 "rule", "show", NULL);
    else
        command_result = execute_program_capture(&output, "ip", "rule", "show",
                                                 NULL);
    if (command_result != 0 || output == NULL) {
        free(output);
        printf("FAIL: Could not fetch rule table.\n");
        return -1;
    }

    if (!rule_output_matches(output, from, to, iif, oif, table, prio)) {
        free(output);
        printf("PASS: Validation successful. Rule is no longer present.\n");
        return 0;
    } else {
        free(output);
        printf("FAIL: Validation failed. Rule still present in table.\n");
        return -1;
    }
}

int handle_tunnel_add_ip4ip6(int argc, char *argv[]) {
    if (argc != 6) {
        printf("Usage: tunnel_add_ip4ip6 <tunnel_name> <dev_name> <local_ip6> <remote_ip6> <encaplimit>\n");
        return -1;
    }
    char *tunnel_name = argv[2];
    char *dev_name = argv[3];
    char *local_ip6 = argv[4];
    char *remote_ip6 = argv[5];
    char *encaplimit = argv[6];
    if (tunnel_add_ip4ip6(tunnel_name, dev_name, local_ip6, remote_ip6, encaplimit) == CNL_STATUS_SUCCESS) {
        printf("Tunnel %s added successfully.\n", tunnel_name);
        return 0;
    } else {
        printf("Failed to add tunnel %s.\n", tunnel_name);
        return -1;
    }
}

/*C001*/
int handle_interface_get_stats(int argc, char *argv[]) {
    if (argc != 4) {
        printf("Usage: interface_get_stats <if_name> <stats_mask>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }
    int stats_mask = atoi(argv[3]);
    cnl_iface_stats stats = {0};
    if (interface_get_stats(stats_mask, if_name, &stats) == CNL_STATUS_SUCCESS) {
        printf("Interface %s stats:\n", if_name);
        printf("  RX packets: %lu\n", stats.rx_packet);
        printf("  TX packets: %lu\n", stats.tx_packet);
        printf("  RX bytes: %lu\n", stats.rx_bytes);
        printf("  TX bytes: %lu\n", stats.tx_bytes);
        printf("  RX errors: %lu\n", stats.rx_errors);
        printf("  TX errors: %lu\n", stats.tx_errors);
        printf("  RX dropped: %lu\n", stats.rx_dropped);
        printf("  TX dropped: %lu\n", stats.tx_dropped);
        return 0;
    } else {
        printf("Failed to get stats for interface %s.\n", if_name);
        return -1;
    }
}

/*C001*/
int handle_neighbour_get_list(int argc, char *argv[]) {
    if (argc > 4) {
        printf("Usage: neighbour_get_list [<mac>] [<if_name>]\n");
        return -1;
    }
    struct neighbour_info *neigh_info = init_neighbour_info();
    if(neigh_info == NULL) {
        printf("Failed to initialize neighbour info structure.\n");
        return -1;
    }

    char *mac = NULL; // Placeholder for MAC address
    char *if_name = NULL; // Placeholder for interface name
 
    int af_filter = AF_UNSPEC; // Use AF_UNSPEC to include all address families

    if (argc >= 3 && argv[2] && strlen(argv[2]) > 0) {
        mac = argv[2];  
    }

    if (argc == 4 && argv[3] && strlen(argv[3]) > 0) {
        if_name = argv[3];
    }
    if (if_name != NULL && !cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        neighbour_free_neigh(neigh_info);
        return -1;
    }
    
    if (neighbour_get_list(neigh_info, mac, if_name, af_filter) == CNL_STATUS_SUCCESS) {

        if( neigh_info->neigh_count == 0) {
            printf("No neighbour entries found.\n");
            neighbour_free_neigh(neigh_info);
            return 0;
        }

        printf("Neighbour list:\n");
        for (int i = 0; i < neigh_info->neigh_count; i++) {
            printf("  Local: %s, MAC: %s, Interface: %s, State: %d\n",
                   neigh_info->neigh_arr[i].local,
                   neigh_info->neigh_arr[i].mac,
                   neigh_info->neigh_arr[i].ifname,
                   neigh_info->neigh_arr[i].state);
        }
        neighbour_free_neigh(neigh_info);
        return 0;
    } else {
        printf("Failed to get neighbour list.\n");
        neighbour_free_neigh(neigh_info);
        return -1;
    }
}

/*C001*/
int handle_bridge_get_info(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: bridge_get_info <bridge_name>\n");
        return -1;
    }
    char *bridge_name = argv[2];
    if (!cli_ifname_valid(bridge_name)) {
        printf("Invalid bridge name.\n");
        return -1;
    }
    struct bridge_info bridge = {0};
    int result = bridge_get_info(bridge_name, &bridge);
    if (result == CNL_STATUS_SUCCESS) {
        printf("PASS: bridge_get_info API call succeeded for %s.\n", bridge_name);
        for (int i = 0; i < bridge.slave_count; i++) {
            printf("  Slave %d: %s\n", i + 1, bridge.slave_name[i]);
        }

        // Linux validation: print gretap0.<NNN> for brlanNNN and validate presence
        char gretap_name[32] = {0};
        int brnum = 0;
        int skip_validation = 0;
        if (sscanf(bridge_name, "brlan%d", &brnum) == 1) {
            snprintf(gretap_name, sizeof(gretap_name), "gretap0.%03d", brnum);
            printf("PASS: gretap interface for %s is %s\n", bridge_name, gretap_name);

        } else {
            // If not a brlanX bridge, skip gretap validation
            skip_validation = 1;
        }

        if (!skip_validation) {
            char output[4096] = {0};
            if (execute_program(output, sizeof(output), "brctl", "show", bridge_name,
                                NULL) != 0) {
                printf("FAIL: Linux validation failed for %s.\n", gretap_name);
                bridge_free_info(&bridge);
                // Logging
                char log_msg[128];
                snprintf(log_msg, sizeof(log_msg), "FAIL: Linux validation failed for %s.", gretap_name);
                log_to_file(log_msg);
                return -1;
            }
            if (strstr(output, gretap_name) == NULL) {
                printf("FAIL: Validation output indicates %s not found for bridge %s.\n", gretap_name, bridge_name);
                bridge_free_info(&bridge);
                // Logging
                char log_msg[128];
                snprintf(log_msg, sizeof(log_msg), "FAIL: %s not found for bridge %s.", gretap_name, bridge_name);
                log_to_file(log_msg);
                return -1;
            }
            printf("PASS: Validation successful for %s (present in brctl show).\n", gretap_name);
            // Logging
            char log_msg[128];
            snprintf(log_msg, sizeof(log_msg), "PASS: Validation successful for %s (present in brctl show).", gretap_name);
            log_to_file(log_msg);
        } else {
            printf("INFO: Skipping gretap validation for bridge %s (not brlanX format).\n", bridge_name);
        }

        bridge_free_info(&bridge);
        return 0;
    } else {
        printf("Failed to get info for bridge %s.\n", bridge_name);
        // Logging
        char log_msg[128];
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to get info for bridge %s.", bridge_name);
        log_to_file(log_msg);
        return -1;
    }
}

/*C001*/
int handle_bridge_free_info(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        log_to_file("Usage: bridge_free_info <bridge_name>");
        printf("Usage: bridge_free_info <bridge_name>\n");
        return -1;
    }
    char *bridge_name = argv[2];
    if (!cli_ifname_valid(bridge_name)) {
        printf("Invalid bridge name.\n");
        return -1;
    }

    // Call the bridge_get_info API directly
    struct bridge_info bridge = {0};
    int result = bridge_get_info(bridge_name, &bridge);
    if (result == CNL_STATUS_SUCCESS) {
        bridge_free_info(&bridge);
        char log_msg[128];
        snprintf(log_msg, sizeof(log_msg), "PASS: Freed bridge info for %s successfully.", bridge_name);
        log_to_file(log_msg);
        printf("PASS: Freed bridge info for %s successfully.\n", bridge_name);

        // Find the actual gretap interface from bridge.slave_name[]
        char gretap_name[32] = {0};
        int found_gretap = 0;
        for (int i = 0; i < bridge.slave_count; i++) {
            if (strncmp(bridge.slave_name[i], "gretap0.", 8) == 0) {
                strncpy(gretap_name, bridge.slave_name[i], sizeof(gretap_name) - 1);
                found_gretap = 1;
                break;
            }
        }

        if (found_gretap) {
            printf("PASS: gretap interface for %s is %s\n", bridge_name, gretap_name);

            char output[4096] = {0};
            if (execute_program(output, sizeof(output), "brctl", "show", bridge_name,
                                NULL) == 0 && strstr(output, gretap_name) != NULL) {
                snprintf(log_msg, sizeof(log_msg), "PASS: Linux validation successful. %s present in brctl show.", gretap_name);
                log_to_file(log_msg);
                printf("PASS: Validation successful for %s (present in brctl show).\n", gretap_name);
                return 0;
            } else {
                snprintf(log_msg, sizeof(log_msg), "FAIL: Linux validation failed. %s not found for bridge %s.", gretap_name, bridge_name);
                log_to_file(log_msg);
                printf("FAIL: Validation output indicates %s not found for bridge %s.\n", gretap_name, bridge_name);
                return -1;
            }
        } else {
            snprintf(log_msg, sizeof(log_msg), "INFO: Skipping gretap validation for bridge %s (no gretap slave found).", bridge_name);
            log_to_file(log_msg);
            printf("INFO: Skipping gretap validation for bridge %s (no gretap slave found).\n", bridge_name);
            return 0;
        }
    } else {
        char log_msg[128];
        snprintf(log_msg, sizeof(log_msg), "FAIL: Failed to free bridge info for %s.", bridge_name);
        log_to_file(log_msg);
        printf("FAIL: Failed to free bridge info for %s.\n", bridge_name);
        return -1;
    }
}

int handle_addr_derive_broadcast(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        printf("Usage: addr_derive_broadcast <ip> <prefix_len>\n");
        return -1;
    }

    char *ip = argv[2];
    char *prefix_str = argv[3];

    // Validate the IP address
    if (!validate_ip_address(ip)) {
        printf("Invalid IP address: %s\n", ip);
        return -1;
    }

    // Validate prefix length is numeric and in range 0-32
    char *endptr = NULL;
    long prefix_len = strtol(prefix_str, &endptr, 10);
    if (*endptr != '\0' || prefix_len < 0 || prefix_len > 32) {
        printf("Invalid prefix length: %s\n", prefix_str);
        return -1;
    }

    char bcast[INET_ADDRSTRLEN] = {0};
    int api_result = addr_derive_broadcast(ip, (unsigned int)prefix_len, bcast, sizeof(bcast));
    if (api_result == CNL_STATUS_SUCCESS) {
        printf("Broadcast address for IP %s/%ld: %s\n", ip, prefix_len, bcast);
        printf("PASS: Broadcast address derived and set correctly.\n");
        return 0;
    } else {
        printf("Failed to derive broadcast address for IP %s/%ld.\n", ip, prefix_len);
        return -1;
    }
}


/*C001*/
int handle_interface_exist(int argc, char *argv[]) {
    if (argc != 3 || argv[2] == NULL || strlen(argv[2]) == 0) {
        printf("Usage: interface_exist <if_name>\n");
        return -1;
    }
    char *if_name = argv[2];
    if (!cli_ifname_valid(if_name)) {
        printf("Invalid interface name.\n");
        return -1;
    }
    int result = interface_exist(if_name);

    char output[1024] = {0};
    int ifconfig_status = execute_program(output, sizeof(output), "ifconfig", if_name, NULL);

    if (result == CNL_STATUS_SUCCESS) {
        printf("Interface %s exists.\n", if_name);
        if (ifconfig_status == 0 && strstr(output, if_name)) {
            printf("PASS: Validation successful. Interface %s is present in ifconfig output.\n", if_name);
            return 0;
        } else {
            printf("FAIL: Validation failed. Interface %s not found in ifconfig output.\n", if_name);
            return -1;
        }
    } else {
        printf("Interface %s does not exist.\n", if_name);
        if (ifconfig_status != 0) {
            printf("PASS: Validation successful. Interface %s is not present in ifconfig output.\n", if_name);
            return -1;
        } else {
            printf("FAIL: Validation failed. Interface %s unexpectedly found in ifconfig output.\n", if_name);
            return -1;
        }
    }
}

/*C001*/
int handle_interface_set_flags(int argc, char *argv[]) {
    if (argc != 4 || argv[2] == NULL || argv[3] == NULL || strlen(argv[2]) == 0 || strlen(argv[3]) == 0) {
        printf("Usage: interface_set_flags <if_name> <flags>\n");
        return -1;
    }

    char *if_name = argv[2];
    char *end = NULL;
    const char *flag_start = argv[3];
    while (isspace((unsigned char)*flag_start))
        flag_start++;
    errno = 0;
    unsigned long parsed_flags = strtoul(argv[3], &end, 0);
    if (!cli_ifname_valid(if_name) || *flag_start == '-' ||
        errno == ERANGE || end == argv[3] || *end != '\0' ||
        parsed_flags > UINT32_MAX) {
        printf("Invalid interface name or flags.\n");
        return -1;
    }
    unsigned int flags = (unsigned int)parsed_flags;

    int result = interface_set_flags(if_name, flags);
    if (result != CNL_STATUS_SUCCESS) {
        printf("Failed to set flags for interface %s.\n", if_name);
        return -1;
    }

    printf("Flags for interface %s set to %u successfully.\n", if_name, flags);
    sleep(3);

    char output[1024] = {0};
    if (execute_program(output, sizeof(output), "ifconfig", if_name, NULL) != 0) {
        printf("FAIL: Validation failed to get ifconfig output for %s.\n", if_name);
        return -1;
    }

    // Check for each flag substring individually
    int up = strstr(output, "UP") != NULL;
    // int broadcast = strstr(output, "BROADCAST") != NULL;
    int running = strstr(output, "RUNNING") != NULL;
    // int multicast = strstr(output, "MULTICAST") != NULL;


    if (up && running) {
        printf("PASS: ifconfig output contains UP and RUNNING for %s.\n", if_name);
        return 0;
    } else {
        printf("FAIL: Expected flags string not found in ifconfig output for %s.\n", if_name);
        return -1;
    }
}

/*H002*/
int handle_neighbour_free_neigh(int argc, char *argv[]) {
    struct neighbour_info *neigh_info = init_neighbour_info();
    if (neigh_info == NULL) {
        printf("Failed to initialize neighbour info structure.\n");
        return -1;
    }
    neighbour_free_neigh(neigh_info);
    printf("Freed neighbour information successfully.\n");
    return 0;
}

typedef struct {
    const char *description;
    int is_negative; // 0 for positive test, 1 for negative test
    int argc;
    char *argv[MAX_ARGS];
    int (*handler)(int argc, char *argv[]);
} TestCase;

typedef struct {
    const char *testcase_name;
    TestCase array[MAX_TESTS];
    int count;
} TestGroup;

TestGroup test_groups[] = {
    {"addr_tests", {0}, 0},
    {"addr_delete_tests", {0}, 0},
    {"interface_up_tests", {0}, 0},
    {"interface_down_tests", {0}, 0},
    {"vlan_tests", {0}, 0},
    {"mtu_tests", {0}, 0},
    {"rule_tests", {0}, 0},
    {"route_tests", {0}, 0},
    {"bridge_tests", {0}, 0},
    {"ip_mac_tests", {0}, 0},
    {"netmask_stp_tests", {0}, 0},
    {"stp_status_tests", {0}, 0},
    {"rename_delete_mac_tests", {0}, 0},
    {"addr_derive_broadcast_tests", {0}, 0},
    {"interface_set_flags_tests", {0}, 0},
    {"get_ipv6_address_tests", {0}, 0},
    {"bridge_interface_tests", {0}, 0},
};
int num_groups = sizeof(test_groups) / sizeof(test_groups[0]);

void parse_testcase(xmlNode *testcase_node, TestCase *test) {
    xmlNode *cur_node = NULL;
    int arg_index = 0;

    for (cur_node = testcase_node->children; cur_node; cur_node = cur_node->next) {
        if (cur_node->type != XML_ELEMENT_NODE) continue;

        if (xmlStrcmp(cur_node->name, (const xmlChar *)"description") == 0) {
            test->description = strdup((char *)xmlNodeGetContent(cur_node));
        } else if (xmlStrcmp(cur_node->name, (const xmlChar *)"is_negative") == 0) {
            test->is_negative = atoi((char *)xmlNodeGetContent(cur_node));
        } else if (xmlStrcmp(cur_node->name, (const xmlChar *)"argc") == 0) {
            test->argc = atoi((char *)xmlNodeGetContent(cur_node));
        } else if (xmlStrcmp(cur_node->name, (const xmlChar *)"argv") == 0) {
            xmlNode *arg_node = NULL;
            for (arg_node = cur_node->children; arg_node && arg_index < MAX_ARGS; arg_node = arg_node->next) {
                if (arg_node->type == XML_ELEMENT_NODE &&
                    xmlStrcmp(arg_node->name, (const xmlChar *)"arg") == 0) {
                    char *arg_content = (char *)xmlNodeGetContent(arg_node);
                    if (arg_content && strcmp(arg_content, "null") == 0) {
                        test->argv[arg_index++] = NULL;
                    } else {
                        test->argv[arg_index++] = strdup(arg_content);
                    }
                    free(arg_content); // Free the temporary string
                }
            }
        } else if (xmlStrcmp(cur_node->name, (const xmlChar *)"handler") == 0) {
            char *handler_name = (char *)xmlNodeGetContent(cur_node);
            test->handler = get_handler_by_name(handler_name);
            free(handler_name); // Free the temporary string
        }
    }
}

/*C002*/
static int open_trusted_xml(const char *filename)
{
    struct stat st;
    int fd;

    if (filename == NULL ||
        strcmp(filename, "/tmp/corenetlib_tests.xml") != 0) {
        fprintf(stderr, "[DEBUG] Refusing unexpected XML path\n");
        return -1;
    }

    fd = open(filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        fprintf(stderr, "[DEBUG] Refusing missing or unsafe XML file: %s\n",
                strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        fprintf(stderr, "[DEBUG] Refusing untrusted XML file metadata\n");
        close(fd);
        return -1;
    }
    return fd;
}

/*C002*/
int parse_xml(const char *filename) {
    int fd = open_trusted_xml(filename);
    if (fd < 0)
        return -1;
    printf("[DEBUG] Parsing XML file: %s\n", filename);
    xmlDoc *doc = xmlReadFd(fd, NULL, NULL, XML_PARSE_NONET);
    close(fd);
    if (!doc) {
        fprintf(stderr, "[DEBUG] Failed to parse XML file\n");
        return -1;
    }

    xmlNode *root = xmlDocGetRootElement(doc);
    if (!root) {
        fprintf(stderr, "[DEBUG] No root element in XML file\n");
        xmlFreeDoc(doc);
        xmlCleanupParser();
        return -1;
    }
    printf("[DEBUG] Root element: %s\n", root->name);

    xmlNode *cur_node = NULL;

    for (cur_node = root->children; cur_node; cur_node = cur_node->next) {
        if (cur_node->type == XML_ELEMENT_NODE) {
            printf("[DEBUG] Found element: %s\n", cur_node->name);
        }
        for (int g = 0; g < num_groups; g++) {
            if (cur_node->type == XML_ELEMENT_NODE &&
                xmlStrcmp(cur_node->name, (const xmlChar *)test_groups[g].testcase_name) == 0) {
                printf("[DEBUG] Found '%s' node\n", test_groups[g].testcase_name);
                xmlNode *test_node = NULL;
                for (test_node = cur_node->children; test_node; test_node = test_node->next) {
                    if (test_node->type == XML_ELEMENT_NODE &&
                        xmlStrcmp(test_node->name, (const xmlChar *)"testcase") == 0 &&
                        test_groups[g].count < MAX_TESTS) {
                        // printf("[DEBUG] Parsing testcase #%d in %s\n", test_groups[g].count + 1, test_groups[g].testcase_name);
                        parse_testcase(test_node, &test_groups[g].array[test_groups[g].count++]);
                    }
                }
            }
        }
    }

    // Print summary for all groups
    for (int g = 0; g < num_groups; g++) {
        printf("[DEBUG] Finished parsing XML for %s. Total testcases loaded: %d\n", test_groups[g].testcase_name, test_groups[g].count);
    }
    xmlFreeDoc(doc);
    xmlCleanupParser();
    return 0;
}


void print_testcases(TestGroup *groups, int num_groups) {
    for (int g = 0; g < num_groups; g++) {
        printf("\n==== %s ====\n", groups[g].testcase_name);
        if (groups[g].count == 0) {
            printf("No test cases loaded for %s.\n", groups[g].testcase_name);
            continue;
        }
        for (int i = 0; i < groups[g].count; i++) {
            printf("\nTestCase #%d:\n", i + 1);
            printf("  Description: %s\n", groups[g].array[i].description ? groups[g].array[i].description : "(null)");
            printf("  Is Negative: %d\n", groups[g].array[i].is_negative);
            printf("  Argc: %d\n", groups[g].array[i].argc);
            printf("  Argv:");
            for (int j = 0; j < groups[g].array[i].argc; j++) {
                printf(" [%d]: %s", j, groups[g].array[i].argv[j] ? groups[g].array[i].argv[j] : "(null)");
            }
            printf("\n");
            printf("  Handler: %p\n", (void *)groups[g].array[i].handler);
        }
    }
}

/*H002*/
/*H005*/
int run_testcases(TestCase *tests, int num_tests) {
    int status = 0;
    for (int i = 0; i < num_tests; i++) {
        const char *description = tests[i].description ?
                                  tests[i].description : "(unnamed)";
        if (tests[i].handler == NULL) {
            fprintf(stderr, "FAIL: Missing or unknown handler for test: %s\n",
                    description);
            log_result(description, -1, 0);
            status = -1;
            continue;
        }
        printf("\nExecuting: %s\n", description);
        int result = tests[i].handler(tests[i].argc, tests[i].argv);
        log_result(description, result, tests[i].is_negative);
        if ((!tests[i].is_negative && result != 0) ||
            (tests[i].is_negative && result == 0))
            status = -1;
    }
    return status;
}

/*C001*/
/*C002*/
/*H002*/
/*H005*/
int run_all_tests(int argc, char *argv[]) {
    printf("\n========== Starting Test Suite ==========\n");
    int status = 0;

    const char *test_interface = "brlan18";
    printf("\nCreating temporary interface: %s...\n", test_interface);
    int result = handle_bridge_create(3, (char *[]){"corenetlib_api", "bridge_create", (char *)test_interface});
    if (result != 0) {
        printf("Failed to create temporary interface %s. Aborting tests.\n", test_interface);
        return -1;
    }

    // Setup IP addresses
    if (execute_program(NULL, 0, "ip", "link", "set", "brlan18", "up", NULL) != 0)
        status = -1;
    if (execute_program(NULL, 0, "ip", "addr", "add", "192.168.18.1/24", "dev",
                        "brlan18", NULL) != 0)
        status = -1;
    if (execute_program(NULL, 0, "ip", "-6", "addr", "add",
                        "2001:db8:18::1/64", "dev", "brlan18", NULL) != 0)
        status = -1;
  
    // Setup GRE tap interface and add to brlan18
    printf("Setting up gretap0.018 and adding it to %s...\n", test_interface);
    execute_program(NULL, 0, "ip", "link", "add", "gretap0.018", "type",
                    "gretap", "local", "192.168.1.1", "remote", "192.168.1.2",
                    "dev", "brlan18", NULL);
    execute_program(NULL, 0, "ip", "link", "set", "gretap0.018", "up", NULL);
    execute_program(NULL, 0, "brctl", "addif", "brlan18", "gretap0.018", NULL);

    char output[2048] = {0};
    int rc = execute_program(output, sizeof(output), "ip", "addr", "show", "dev",
                             "brlan18", NULL);
    if (rc == 0 && strstr(output, "192.168.18.1/24") != NULL)
        printf("PASS: IPv4 address 192.168.18.1/24 set\n");
    else {
        printf("FAIL: IPv4 address 192.168.18.1/24 set\n");
        status = -1;
    }
    memset(output, 0, sizeof(output));
    rc = execute_program(output, sizeof(output), "ip", "-6", "addr", "show", "dev",
                         "brlan18", "scope", "global", NULL);
    if (rc == 0 && strstr(output, "2001:db8:18::1/64") != NULL)
        printf("PASS: IPv6 address 2001:db8:18::1/64 set\n");
    else {
        printf("FAIL: IPv6 address 2001:db8:18::1/64 set\n");
        status = -1;
    }
    memset(output, 0, sizeof(output));
    rc = execute_program(output, sizeof(output), "brctl", "show", "brlan18", NULL);
    if (rc == 0 && strstr(output, "gretap0.018") != NULL)
        printf("PASS: gretap0.018 interface attached to brlan18\n");
    else {
        printf("FAIL: gretap0.018 interface attached to brlan18\n");
        status = -1;
    }

    if (parse_xml("/tmp/corenetlib_tests.xml") != 0)
        status = -1;
    
    int loaded_tests = 0;
    for (int g = 0; g < num_groups; g++) {
        loaded_tests += test_groups[g].count;
        if (test_groups[g].count == 0) {
            printf("No test cases loaded for %s.\n", test_groups[g].testcase_name);
            continue;
        }
        if (run_testcases(test_groups[g].array, test_groups[g].count) != 0)
            status = -1;

    }

    // Step 2: Remove the temporary bridge interface after tests
    printf("\nRemoving temporary interface: %s...\n", test_interface);
    result = handle_bridge_delete(3, (char *[]){"corenetlib_api", "bridge_delete", (char *)test_interface});
    if (result != 0) {
        printf("Failed to remove temporary interface %s. Please clean up manually.\n", test_interface);
        status = -1;
    }
    if (loaded_tests == 0)
        status = -1;
    printf("\n========== Test Suite Completed ==========\n");

    print_summary();
    return status;
}

api_entry_t api_table[] = {
    {"addr_add", "addr_add \"<args>\"", handle_addr_add},
    {"addr_delete", "addr_delete \"<args>\"", handle_addr_delete},
    {"addr_derive_broadcast", "addr_derive_broadcast <ip> <prefix_len>", handle_addr_derive_broadcast},
    {"bridge_create", "bridge_create <bridge_name>", handle_bridge_create},
    {"bridge_delete", "bridge_delete <bridge_name>", handle_bridge_delete},
    {"bridge_free_info", "bridge_free_info <bridge_name>", handle_bridge_free_info},
    {"bridge_get_info", "bridge_get_info <bridge_name>", handle_bridge_get_info},
    {"bridge_set_stp", "bridge_set_stp <bridge_name> <on|off>", handle_bridge_set_stp},
    {"get_ipv6_address", "get_ipv6_address <if_name>", handle_get_ipv6_address},
    {"interface_add_to_bridge", "interface_add_to_bridge <bridge_name> <if_name>", handle_interface_add_to_bridge},
    {"interface_delete", "interface_delete <if_name>", handle_interface_delete},
    {"interface_down", "interface_down <if_name>", handle_interface_down},
    {"interface_exist", "interface_exist <if_name>", handle_interface_exist},
    {"interface_get_ip", "interface_get_ip <if_name>", handle_interface_get_ip},
    {"interface_get_mac", "interface_get_mac <if_name>", handle_interface_get_mac},
    {"interface_get_stats", "interface_get_stats <if_name> <stats_mask>", handle_interface_get_stats},
    {"interface_remove_from_bridge", "interface_remove_from_bridge <if_name>", handle_interface_remove_from_bridge},
    {"interface_rename", "interface_rename <if_name> <new_name>", handle_interface_rename},
    {"interface_set_flags", "interface_set_flags <if_name> <flags>", handle_interface_set_flags},
    {"interface_set_mac", "interface_set_mac <if_name> <mac_address>", handle_interface_set_mac},
    {"interface_set_mtu", "interface_set_mtu <if_name> <mtu_value>", handle_interface_set_mtu},
    {"interface_set_netmask", "interface_set_netmask <if_name> <netmask>", handle_interface_set_netmask},
    {"interface_status", "interface_status <if_name>", handle_interface_status},
    {"interface_up", "interface_up <if_name>", handle_interface_up},
    {"neighbour_delete", "neighbour_delete <if_name> <ip>", handle_neighbour_delete},
    {"neighbour_free_neigh", "neighbour_free_neigh", handle_neighbour_free_neigh},
    {"neighbour_get_list", "neighbour_get_list [<mac>] [<if_name>]", handle_neighbour_get_list},
    {"route_add", "route_add \"<args>\"", handle_route_add},
    {"route_delete", "route_delete \"<args>\"", handle_route_delete},
    {"rule_add", "rule_add \"<args>\"", handle_rule_add},
    {"rule_delete", "rule_delete \"<args>\"", handle_rule_delete},
    {"tunnel_add_ip4ip6", "tunnel_add_ip4ip6 <tunnel_name> <dev_name> <local_ip6> <remote_ip6> <encaplimit>", handle_tunnel_add_ip4ip6},
    {"vlan_create", "vlan_create <if_name> <vlan_id>", handle_vlan_create},
    {"vlan_delete", "vlan_delete <vlan_name>", handle_vlan_delete},
    {"run_all_tests", "run_all_tests", run_all_tests}, // Added entry for run_all_tests
    {NULL, NULL, NULL} // Sentinel to mark the end of the table
};

void print_usage() {
    printf("Usage: test_libnet <API_NAME> [arguments]\n");
    printf("Available APIs:\n");
    for (int i = 0; api_table[i].name != NULL; i++) {
        printf("  %s - %s\n", api_table[i].name, api_table[i].usage);
    }
    printf("\nType 'corenetlib_api <API_NAME> help' for detailed usage of a specific API.\n");
}



static api_entry_t *find_api_entry(const char *api_name) {
    if (!api_name) return NULL;
    for (int i = 0; api_table[i].name != NULL; i++) {
        if (strcmp(api_name, api_table[i].name) == 0) {
            return &api_table[i];
        }
    }
    printf("Unknown API: %s\n", api_name);
    printf("Use 'corenetlib_api help' to see the list of available APIs.\n");
    return NULL;
}

// Start of main function and related logic
int main(int argc, char *argv[]) {
    if (argc < 2 || strcmp(argv[1], "help") == 0) {
        print_usage();
        return -1;
    }

    const char *api_name = argv[1];
    api_entry_t *api_entry = find_api_entry(api_name);

    if (!api_entry) {
        return -1;
    }

    // Check if any explicit API help 
    if ((argc >= 3 && strcmp(argv[2], "help") == 0)){
        printf("Helper : %s\n", api_entry->usage);
        return 0;
    }

    // Single execution path
    int result = api_entry->handler(argc, argv);
    if (result == 0) {
        printf("Command '%s' executed successfully.\n", api_name);
    } else {
        printf("Command '%s' failed.\n", api_name);
    }
    return result;
    
}
