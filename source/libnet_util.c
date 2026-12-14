/*
 * Copyright 2020 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <pthread.h>
#include <arpa/inet.h>

#include <netlink/errno.h>
#include <netlink/route/neighbour.h>
#include <netlink/route/link.h>
#include <netlink/route/addr.h>
#include <netlink/route/route.h>
#include <netlink/route/rule.h>

#include "safec_lib_common.h"

#include "libnet.h"
#include "libnet_util.h"

/************** Common helpers ******************/

static int parse_unsigned_field(const char *input, unsigned long maximum,
                                unsigned long *value);

/*H004*/
static pthread_once_t table_names_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t table_names_lock = PTHREAD_MUTEX_INITIALIZER;
static int table_names_status;
static int table_names_metadata_valid;
static dev_t table_names_device;
static ino_t table_names_inode;
static off_t table_names_size;
static struct timespec table_names_mtime;
/*H004*/
struct route_table_name {
        unsigned int id;
        char *name;
        struct route_table_name *next;
};
static struct route_table_name *table_names;

/*H004*/
static void remember_table_names_metadata(void)
{
        struct stat st;

        if (stat("/etc/iproute2/rt_tables", &st) != 0) {
                table_names_metadata_valid = 0;
                return;
        }
        table_names_device = st.st_dev;
        table_names_inode = st.st_ino;
        table_names_size = st.st_size;
        table_names_mtime = st.st_mtim;
        table_names_metadata_valid = 1;
}

/*H004*/
static int table_names_file_changed(void)
{
        struct stat st;

        if (stat("/etc/iproute2/rt_tables", &st) != 0)
                return table_names_metadata_valid;
        return !table_names_metadata_valid ||
               st.st_dev != table_names_device ||
               st.st_ino != table_names_inode ||
               st.st_size != table_names_size ||
               st.st_mtim.tv_sec != table_names_mtime.tv_sec ||
               st.st_mtim.tv_nsec != table_names_mtime.tv_nsec;
}

/*H004*/
static void load_table_names(void)
{
        struct route_table_name *new_names = NULL;
        struct route_table_name *entry;
        char line[256];
        FILE *file;

        remember_table_names_metadata();
        file = fopen("/etc/iproute2/rt_tables", "r");
        if (file == NULL) {
                table_names_status = -1;
                goto REPLACE;
        }

        while (fgets(line, sizeof(line), file) != NULL) {
                unsigned long id;
                char *comment = strchr(line, '#');
                char name[128];
                char *end;

                if (strchr(line, '\n') == NULL &&
                    strlen(line) == sizeof(line) - 1) {
                        int character;

                        while ((character = fgetc(file)) != '\n' &&
                               character != EOF) {
                        }
                        if (comment == NULL)
                                continue;
                }
                if (comment != NULL)
                        *comment = '\0';
                errno = 0;
                id = strtoul(line, &end, 0);
                if (line == end || errno == ERANGE ||
                    id > UINT32_MAX || sscanf(end, " %127s", name) != 1)
                        continue;
                entry = calloc(1, sizeof(*entry));
                if (entry == NULL) {
                        fclose(file);
                        table_names_status = -1;
                        while (new_names != NULL) {
                                entry = new_names;
                                new_names = entry->next;
                                free(entry->name);
                                free(entry);
                        }
                        goto REPLACE;
                }
                entry->id = (unsigned int)id;
                entry->name = strdup(name);
                if (entry->name == NULL) {
                        fclose(file);
                        free(entry);
                        table_names_status = -1;
                        while (new_names != NULL) {
                                entry = new_names;
                                new_names = entry->next;
                                free(entry->name);
                                free(entry);
                        }
                        goto REPLACE;
                }
                entry->next = new_names;
                new_names = entry;
        }
        if (ferror(file)) {
                fclose(file);
                table_names_status = -1;
                while (new_names != NULL) {
                        entry = new_names;
                        new_names = entry->next;
                        free(entry->name);
                        free(entry);
                }
                goto REPLACE;
        }
        fclose(file);
        table_names_status = 0;

REPLACE:
        while (table_names != NULL) {
                entry = table_names;
                table_names = entry->next;
                free(entry->name);
                free(entry);
        }
        table_names = new_names;
        if (table_names_status < 0)
                CNL_LOG_ERROR("Failed to read /etc/iproute2/rt_tables\n");
}

/*H004*/
int libnet_route_table_id(const char *name)
{
        int cancel_state = PTHREAD_CANCEL_ENABLE;
        int table_id = -1;
        struct route_table_name *entry;
        int ret = pthread_mutex_lock(&table_names_lock);

        if (ret != 0) {
                CNL_LOG_ERROR("Failed to lock route table names: %s\n",
                              strerror(ret));
                return -1;
        }
        ret = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
        if (ret != 0)
                CNL_LOG_ERROR("Failed to disable cancellation: %s\n",
                              strerror(ret));
        ret = pthread_once(&table_names_once, load_table_names);
        if (ret != 0) {
                CNL_LOG_ERROR("Failed to initialize route table names: %s\n",
                              strerror(ret));
        }
        if (table_names_file_changed() ||
            (table_names_status < 0 && table_names_metadata_valid))
                load_table_names();
        {
                unsigned long numeric_value;
                if (parse_unsigned_field(name, UINT32_MAX, &numeric_value) == 0 &&
                    numeric_value <= INT_MAX)
                        table_id = (int)numeric_value;
        }
        if (table_id < 0) {
                for (entry = table_names; entry != NULL; entry = entry->next) {
                        if (strcasecmp(entry->name, name) == 0) {
                                if (entry->id <= INT_MAX)
                                        table_id = (int)entry->id;
                                break;
                        }
                }
        }
        if (table_id < 0) {
                if (strcasecmp(name, "unspec") == 0 ||
                    strcasecmp(name, "all") == 0)
                        table_id = 0;
                else if (strcasecmp(name, "compat") == 0)
                        table_id = 252;
                else if (strcasecmp(name, "default") == 0)
                        table_id = 253;
                else if (strcasecmp(name, "main") == 0)
                        table_id = 254;
                else if (strcasecmp(name, "local") == 0)
                        table_id = 255;
        }
        ret = pthread_mutex_unlock(&table_names_lock);
        if (ret != 0)
                CNL_LOG_ERROR("Failed to unlock route table names: %s\n",
                              strerror(ret));
        pthread_setcancelstate(cancel_state, NULL);
        return table_id;
}

/*H001*/
static int parse_unsigned_field(const char *input, unsigned long maximum,
                                unsigned long *value)
{
        char *end;
        unsigned long parsed;

        if (input == NULL || input[0] == '\0' || !isdigit((unsigned char)input[0]))
                return -1;
        errno = 0;
        parsed = strtoul(input, &end, 0);
        if (errno == ERANGE || *end != '\0' || parsed > maximum)
                return -1;
        *value = parsed;
        return 0;
}

/*C001*/
int cnl_ifname_valid(const char *name)
{
        size_t i;
        size_t length;

        if (name == NULL)
                return 0;
        length = strnlen(name, IFNAMSIZ);
        if (length == 0 || length >= IFNAMSIZ ||
            (length == 1 && name[0] == '.') ||
            (length == 2 && strcmp(name, "..") == 0))
                return 0;
        for (i = 0; i < length; i++) {
                unsigned char c = (unsigned char)name[i];
                if (c == '/' || c == ':' || isspace(c) || iscntrl(c))
                        return 0;
        }
        return 1;
}

/*C001*/
/*H001*/
int cnl_config_token_valid(const char *token)
{
        size_t i;

        if (token == NULL || token[0] == '\0' || strlen(token) >= IP_ARG_SIZE)
                return 0;
        for (i = 0; token[i] != '\0'; i++) {
                unsigned char c = (unsigned char)token[i];
                if (!isalnum(c) && strchr("_.:/%+-", c) == NULL)
                        return 0;
        }
        return 1;
}

/*H001*/
static int config_string_is_ifname(const char *format, const char *percent)
{
        const char *end = percent;
        const char *start;
        size_t length;

        while (end > format && isspace((unsigned char)end[-1]))
                end--;
        start = end;
        while (start > format && !isspace((unsigned char)start[-1]))
                start--;
        length = (size_t)(end - start);
        return (length == 3 && strncmp(start, "dev", 3) == 0) ||
               (length == 3 && strncmp(start, "iif", 3) == 0) ||
               (length == 3 && strncmp(start, "oif", 3) == 0);
}

/*H001*/
static int config_string_valid(const char *format, const char *percent,
                               const char *value, int precision)
{
        char bounded[IP_ARG_SIZE] = {0};
        size_t i = 0;
        size_t limit = precision >= 0 && precision < (int)sizeof(bounded) ?
                       (size_t)precision : sizeof(bounded) - 1;

        if (value == NULL)
                return 0;
        while (i < limit && value[i] != '\0') {
                bounded[i] = value[i];
                i++;
        }
        if (precision < 0 && i == sizeof(bounded) - 1 &&
            value[i] != '\0')
                return 0;
        if (precision >= 0 && (size_t)precision >= sizeof(bounded) &&
            i == sizeof(bounded) - 1 && value[i] != '\0')
                return 0;
        if (config_string_is_ifname(format, percent))
                return cnl_ifname_valid(bounded);
        if (i == 0)
                return 1;
        return cnl_config_token_valid(bounded);
}

/*H001*/
static int config_fields_valid(const char *format, va_list args)
{
        const char *p;
        int length;
        int precision;
        const char *percent;

        for (p = format; *p != '\0'; p++) {
                if (*p != '%')
                        continue;
                p++;
                if (*p == '%')
                        continue;
                percent = p - 1;
                while (*p != '\0' && strchr("-+ #0", *p) != NULL)
                        p++;
                if (*p == '*') {
                        (void)va_arg(args, int);
                        p++;
                } else {
                        while (isdigit((unsigned char)*p))
                                p++;
                }
                precision = -1;
                if (*p == '.') {
                        p++;
                        precision = 0;
                        if (*p == '*') {
                                precision = va_arg(args, int);
                                p++;
                        } else {
                                while (isdigit((unsigned char)*p)) {
                                        int digit = *p - '0';
                                        precision = precision <= IP_ARG_SIZE ?
                                                precision * 10 + digit :
                                                precision;
                                        p++;
                                }
                        }
                }
                length = 0;
                if (*p == 'l') {
                        p++;
                        length = 'l';
                        if (*p == 'l') {
                                p++;
                                length = 'L';
                        }
                } else if (*p == 'h') {
                        p++;
                        length = 'h';
                        if (*p == 'h') {
                                p++;
                                length = 'H';
                        }
                } else if (*p == 'L') {
                        p++;
                        length = 'D';
                } else if (*p != '\0' && strchr("jzt", *p) != NULL) {
                        length = *p++;
                }

                if (*p == 's') {
                        if (length != 0 ||
                            !config_string_valid(format, percent,
                                                 va_arg(args, const char *),
                                                 precision))
                                return 0;
                } else if (*p == 'c') {
                        char encoded[2];
                        int character = va_arg(args, int);
                        unsigned char encoded_character =
                                (unsigned char)character;

                        if (length != 0 || encoded_character == 0)
                                return 0;
                        encoded[0] = (char)encoded_character;
                        encoded[1] = '\0';
                        if (!config_string_valid(format, percent, encoded, -1))
                                return 0;
                } else if (*p == 'd' || *p == 'i') {
                        switch (length) {
                        case 0:
                        case 'h':
                        case 'H':
                                (void)va_arg(args, int);
                                break;
                        case 'l':
                                (void)va_arg(args, long);
                                break;
                        case 'L':
                                (void)va_arg(args, long long);
                                break;
                        case 'j':
                                (void)va_arg(args, intmax_t);
                                break;
                        case 'z':
                                (void)va_arg(args, ssize_t);
                                break;
                        case 't':
                                (void)va_arg(args, ptrdiff_t);
                                break;
                        default:
                                return 0;
                        }
                } else if (*p == 'u' || *p == 'o' ||
                           *p == 'x' || *p == 'X') {
                        switch (length) {
                        case 0:
                        case 'h':
                        case 'H':
                                (void)va_arg(args, unsigned int);
                                break;
                        case 'l':
                                (void)va_arg(args, unsigned long);
                                break;
                        case 'L':
                                (void)va_arg(args, unsigned long long);
                                break;
                        case 'j':
                                (void)va_arg(args, uintmax_t);
                                break;
                        case 'z':
                        case 't':
                                (void)va_arg(args, size_t);
                                break;
                        default:
                                return 0;
                        }
                } else if (*p == 'p') {
                        if (length != 0)
                                return 0;
                        (void)va_arg(args, void *);
                } else if (*p == 'f' || *p == 'F' ||
                           *p == 'e' || *p == 'E' ||
                           *p == 'g' || *p == 'G' ||
                           *p == 'a' || *p == 'A') {
                        if (length == 0 || length == 'l')
                                (void)va_arg(args, double);
                        else if (length == 'D')
                                (void)va_arg(args, long double);
                        else
                                return 0;
                } else {
                        return 0;
                }
        }
        return 1;
}

/*H001*/
int cnl_config_format(char *output, size_t output_size, const char *format, ...)
{
        va_list args;
        va_list check;
        int valid;
        int written;

        if (output == NULL || output_size == 0 || format == NULL) {
                return -1;
        }

        va_start(args, format);
        va_copy(check, args);
        valid = config_fields_valid(format, check);
        va_end(check);
        written = valid ? vsnprintf(output, output_size, format, args) : -1;
        va_end(args);
        if (written < 0 || (size_t)written >= output_size) {
                output[0] = '\0';
                return -1;
        }
        return written;
}

int libnet_connect(struct nl_sock *socket, int proto)
{
        int err = 0;

        err = nl_connect(socket, proto);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to connect netlink socket (proto=%d): %s (err=%d)\n",
                        proto, nl_geterror(err), err);
        }

        return err;
}

struct nl_sock *libnet_alloc_socket(void)
{
        struct nl_sock *socket;

        socket = nl_socket_alloc();
        if (socket == NULL) {
                CNL_LOG_ERROR("Failed to allocate netlink socket\n");
                return NULL;
        }

        return socket;
}

/*C001*/
int libnet_addr_parse(const char *str, int family, struct nl_addr **addr)
{
        int err = 0;
        const char *slash = str == NULL ? NULL : strchr(str, '/');

        if (slash != NULL) {
                char ip[INET6_ADDRSTRLEN];
                struct in6_addr binary;
                size_t length = (size_t)(slash - str);
                unsigned int prefix = 0;
                unsigned int maximum;
                const char *p;

                if (length == 0 || length >= sizeof(ip) || slash[1] == '\0')
                        goto INVALID_PREFIX;
                memcpy(ip, str, length);
                ip[length] = '\0';
                if (inet_pton(AF_INET, ip, &binary) == 1)
                        maximum = 32;
                else if (inet_pton(AF_INET6, ip, &binary) == 1)
                        maximum = 128;
                else
                        goto INVALID_PREFIX;
                for (p = slash + 1; *p != '\0'; p++) {
                        unsigned int digit;

                        if (!isdigit((unsigned char)*p))
                                goto INVALID_PREFIX;
                        digit = (unsigned int)(*p - '0');
                        if (prefix > (maximum - digit) / 10)
                                goto INVALID_PREFIX;
                        prefix = prefix * 10 + digit;
                }
        }

        err = nl_addr_parse(str, family, addr);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to parse address '%s': %s (err=%d)\n",
                        str, nl_geterror(err), err);
                return err;
        }

        return err;

INVALID_PREFIX:
        CNL_LOG_ERROR("Invalid IP address or prefix '%s'\n", str);
        return -NLE_INVAL;
}

struct nl_cache *libnet_alloc_cache(struct nl_sock *socket, const char *name,
                                    int (*ac)(struct nl_sock *, struct nl_cache **))
{
        struct nl_cache *cache;
        int err;

        err = ac(socket, &cache);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to allocate %s cache: %s (err=%d)\n",
                        name, nl_geterror(err), err);
                return NULL;
        }

        return cache;
}

struct nl_cache *libnet_alloc_cache_flags(struct nl_sock *socket,
                                          const char *name, unsigned int flags,
                                          int (*ac)(struct nl_sock *, struct nl_cache **,
                                                    unsigned int))
{
        struct nl_cache *cache;
        int err;

        err = ac(socket, &cache, flags);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to allocate %s cache (flags=0x%x): %s (err=%d)\n",
                        name, flags, nl_geterror(err), err);
                return NULL;
        }

        return cache;
}

/************** Link helpers ******************/

struct rtnl_link *libnet_link_alloc(void)
{
        struct rtnl_link *rt_link;

        rt_link = rtnl_link_alloc();
        if (rt_link == NULL) {
                CNL_LOG_ERROR("Failed to allocate link object\n");
                return NULL;
        }

        return rt_link;
}

struct nl_cache *libnet_link_alloc_cache_family_flags(struct nl_sock *socket,
                                                      int family,
                                                      unsigned int flags)
{
        struct nl_cache *cache;
        int err;

        err = rtnl_link_alloc_cache_flags(socket, family, &cache, flags);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to allocate link cache (family=%d, flags=0x%x): %s (err=%d)\n",
                        family, flags, nl_geterror(err), err);
                return NULL;
        }

        return cache;
}

struct nl_cache *libnet_link_alloc_cache_family(struct nl_sock *socket, int family)
{
        return libnet_link_alloc_cache_family_flags(socket, family, 0);
}

struct nl_cache *libnet_link_alloc_cache(struct nl_sock *socket)
{
        return libnet_link_alloc_cache_family(socket, AF_UNSPEC);
}

struct nl_cache *libnet_link_alloc_cache_flags(struct nl_sock *socket,
                                               unsigned int flags)
{
        return libnet_link_alloc_cache_family_flags(socket, AF_UNSPEC, flags);
}

/************** Address helpers ******************/

struct rtnl_addr *libnet_addr_alloc(void)
{
        struct rtnl_addr *address;

        address = rtnl_addr_alloc();
        if (address == NULL) {
                CNL_LOG_ERROR("Failed to allocate address object\n");
                return NULL;
        }

        return address;
}

int libnet_addr_parse_local(struct rtnl_addr *address, char *args)
{
        struct nl_addr *nl_a;
        int err = 0;

        err = libnet_addr_parse(args, rtnl_addr_get_family(address), &nl_a);
        if (err != 0) {
                return err;
        }

        err = rtnl_addr_set_local(address, nl_a);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to set local address '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);
        }

FREE_ADDR:
        nl_addr_put(nl_a);
        return err;
}

int libnet_addr_parse_dev(struct rtnl_addr *address, struct nl_cache *link_cache,
                          char *args)
{
        int ival;
        int err = 0;

        if (link_cache == NULL) {
                CNL_LOG_ERROR("link_cache is NULL\n");
                return EINVAL;
        }

        ival = rtnl_link_name2i(link_cache, args);
        if (ival <= 0) {
                CNL_LOG_ERROR("Link '%s' does not exist or invalid index\n", args);
                return ENOENT;
        }

        rtnl_addr_set_ifindex(address, ival);
        return err;
}

int libnet_addr_parse_label(struct rtnl_addr *address, char *args)
{
        int err = 0;

        err = rtnl_addr_set_label(address, args);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to set address label '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);
        }

        return err;
}

int libnet_addr_parse_peer(struct rtnl_addr *address, char *args)
{
        struct nl_addr *nl_a;
        int err = 0;

        err = libnet_addr_parse(args, rtnl_addr_get_family(address), &nl_a);
        if (err != 0) {
                return err;
        }

        err = rtnl_addr_set_peer(address, nl_a);
        if (err < 0)
                CNL_LOG_ERROR("Failed to set peer address '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);

FREE_ADDR:
        nl_addr_put(nl_a);
        return err;
}

int libnet_addr_parse_broadcast(struct rtnl_addr *address, char *args)
{
        struct nl_addr *nl_a;
        int err = 0;

        err = libnet_addr_parse(args, rtnl_addr_get_family(address), &nl_a);
        if (err != 0) {
                return err;
        }

        err = rtnl_addr_set_broadcast(address, nl_a);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to set broadcast address '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);
                goto FREE_ADDR;
        }

FREE_ADDR:
        nl_addr_put(nl_a);
        return err;
}

static uint32_t parse_lifetime(const char *args, int *err)
{
        uint64_t msecs;

        if (!strcasecmp(args, "forever"))
                return 0xFFFFFFFFU;

        *err = nl_str2msec(args, &msecs);
        if (*err < 0) {
                CNL_LOG_ERROR("Failed to parse time string '%s': %s (err=%d)\n",
                        args, nl_geterror(*err), *err);
                return 0;
        }

        *err = 0;
        return (msecs / 1000);
}

int libnet_addr_parse_preferred(struct rtnl_addr *address, char *args)
{
        int err = 0;
        uint32_t lifetime = parse_lifetime(args, &err);

        if (err != 0) {
                return err;
        } else {
                rtnl_addr_set_preferred_lifetime(address, lifetime);
                return 0;
        }
}

int libnet_addr_parse_valid(struct rtnl_addr *address, char *args)
{
        int err = 0;
        uint32_t lifetime = parse_lifetime(args, &err);

        if (err != 0) {
                return err;
        } else {
                rtnl_addr_set_valid_lifetime(address, lifetime);
                return 0;
        }
}

/************** Route helpers ******************/

struct rtnl_route *libnet_route_alloc(void)
{
        struct rtnl_route *rt_route;

        rt_route = rtnl_route_alloc();
        if (rt_route == NULL) {
                CNL_LOG_ERROR("Failed to allocate route object\n");
                return NULL;
        }

        return rt_route;
}

struct nl_cache *libnet_route_alloc_cache(struct nl_sock *socket, int flags)
{
        struct nl_cache *cache;
        int err;

        err = rtnl_route_alloc_cache(socket, AF_UNSPEC, flags, &cache);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to allocate route cache (flags=%d): %s (err=%d)\n",
                        flags, nl_geterror(err), err);
                return NULL;
        }

        return cache;
}

/*
 * Convert addr_str to a netlink address object using the route's address
 * family, then set it as the route destination via rtnl_route_set_dst.
 */
int libnet_route_parse_dst(struct rtnl_route *rt_route, char *args)
{
        struct nl_addr *addr;
        int err = 0;

        err = libnet_addr_parse(args, rtnl_route_get_family(rt_route), &addr);
        if (err != 0) {
                return err;
        }

        err = rtnl_route_set_dst(rt_route, addr);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to set destination address '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);
                goto FREE_ADDR;
        }

FREE_ADDR:
        nl_addr_put(addr);
        return err;
}

/*
 * Parse a comma-separated "name=value" options string, resolve each metric
 * name to its RTAX_* kernel constant via an explicit lookup table, convert
 * the value with strtoul, then apply it via rtnl_route_set_metric.
 */
/*H001*/
int libnet_route_parse_metric(struct rtnl_route *route, char *options)
{
        /*
         * Map metric names to their explicit RTAX_* kernel constants.
         * Using named constants decouples the lookup from any assumed
         * positional ordering and clearly documents the kernel origin.
         */
        static const struct {
                const char *name;
                int         rtax_id;
        } metric_map[] = {
                { "lock",        RTAX_LOCK        },
                { "mtu",         RTAX_MTU         },
                { "window",      RTAX_WINDOW      },
                { "rtt",         RTAX_RTT         },
                { "rttvar",      RTAX_RTTVAR      },
                { "sstresh",     RTAX_SSTHRESH    },
                { "cwnd",        RTAX_CWND        },
                { "advmss",      RTAX_ADVMSS      },
                { "reordering",  RTAX_REORDERING  },
                { "hoplimit",    RTAX_HOPLIMIT    },
                { "initcwnd",    RTAX_INITCWND    },
                { "features",    RTAX_FEATURES    },
        };
        static const size_t metric_map_len = sizeof(metric_map) / sizeof(metric_map[0]);

        char *saveptr = NULL;
        char *token;
        int ret = 0;

        for (token = strtok_r(options, ",", &saveptr);
             token != NULL;
             token = strtok_r(NULL, ",", &saveptr)) {

                const char *metric_name;
                const char *metric_str;
                unsigned long metric_val;
                char *eq;
                size_t i;

                eq = strchr(token, '=');
                if (eq == NULL) {
                        CNL_LOG_ERROR("Metric token \"%s\" is not in name=value form\n", token);
                        return -EINVAL;
                }
                *eq = '\0';
                metric_name = token;
                metric_str  = eq + 1;

                for (i = 0; i < metric_map_len; i++) {
                        if (strcmp(metric_name, metric_map[i].name) == 0)
                                break;
                }
                if (i == metric_map_len) {
                        CNL_LOG_ERROR("Metric name \"%s\" is not recognised\n", metric_name);
                        return -EINVAL;
                }

                if (*metric_str == '\0') {
                        CNL_LOG_ERROR("Metric \"%s\" has no value\n", metric_name);
                        return -EINVAL;
                }

                if (parse_unsigned_field(metric_str, UINT32_MAX, &metric_val) != 0) {
                        CNL_LOG_ERROR("Metric \"%s\" value \"%s\" is not a valid integer\n",
                                metric_name, metric_str);
                        return -EINVAL;
                }

                ret = rtnl_route_set_metric(route, metric_map[i].rtax_id, metric_val);
                if (ret < 0) {
                        CNL_LOG_ERROR("Failed to set metric \"%s\": %s (err=%d)\n",
                                metric_name, nl_geterror(ret), ret);
                        return ret;
                }
        }
        return ret;
}

/*
 * Parse subopt tokens ("dev", "via", "weight", "as") from subopts, resolve
 * each to a nexthop attribute (interface index, gateway address, weight, or
 * new-destination address), then attach the nexthop to rt_route via
 * rtnl_route_add_nexthop.
 */
/*H001*/
int libnet_route_parse_nexthop(struct rtnl_route *rt_route, char *subopts,
                               struct nl_cache *link_cache)
{
        enum {
                NEXTHOP_DEV,
                NEXTHOP_VIA,
                NEXTHOP_WEIGHT,
                NEXTHOP_AS,
        };
        static char *const tokens[] = {
                "dev",
                "via",
                "weight",
                "as",
                NULL,
        };
        unsigned long weight_val;
        struct rtnl_nexthop *nexthop;
        char *tok_val;
        struct nl_addr *nh_addr;
        int link_idx;
        int status = 0;

        if (!(nexthop = rtnl_route_nh_alloc())) {
                CNL_LOG_ERROR("Out of memory\n");
                return ENOMEM;
        }

        while (*subopts != '\0') {
                int ret = getsubopt(&subopts, tokens, &tok_val);
                if (ret == -1) {
                        CNL_LOG_ERROR("Unknown nexthop token %s\n", tok_val);
                        return EINVAL;
                }

                if (tok_val == NULL) {
                        CNL_LOG_ERROR("Missing argument to option %s\n", tokens[ret]);
                        return EINVAL;
                }

                switch (ret) {
                case NEXTHOP_DEV:
                        if (!(link_idx = rtnl_link_name2i(link_cache, tok_val))) {
                                CNL_LOG_ERROR("Link device '%s' does not exist\n", tok_val);
                                return ENOENT;
                        }

                        rtnl_route_nh_set_ifindex(nexthop, link_idx);
                        break;

                case NEXTHOP_VIA:
                        if (rtnl_route_get_family(rt_route) == AF_MPLS) {
                                if ((status = libnet_addr_parse(tok_val, 0, &nh_addr)) != 0) {
                                        return status;
                                }
                                rtnl_route_nh_set_via(nexthop, nh_addr);
                        } else {
                                if ((status = libnet_addr_parse(tok_val, rtnl_route_get_family(rt_route), &nh_addr)) != 0) {
                                        return status;
                                }
                                rtnl_route_nh_set_gateway(nexthop, nh_addr);
                        }
                        nl_addr_put(nh_addr);
                        break;

                case NEXTHOP_AS:
                        if ((status = libnet_addr_parse(tok_val, rtnl_route_get_family(rt_route), &nh_addr)) != 0) {
                                return status;
                        }
                        rtnl_route_nh_set_newdst(nexthop, nh_addr);
                        nl_addr_put(nh_addr);
                        break;

                case NEXTHOP_WEIGHT:
                        if (parse_unsigned_field(tok_val, UINT32_MAX,
                                                 &weight_val) != 0) {
                                CNL_LOG_ERROR("Invalid weight %s, not numeric\n", tok_val);
                                return EINVAL;
                        }
                        rtnl_route_nh_set_weight(nexthop, weight_val);
                        break;
                }
        }

        rtnl_route_add_nexthop(rt_route, nexthop);
        return status;
}

/*
 * Convert addr_str to a netlink address object using the route's address
 * family, then set it as the preferred source address via
 * rtnl_route_set_pref_src.
 */
int libnet_route_parse_pref_src(struct rtnl_route *rt_route, char *args)
{
        struct nl_addr *addr;
        int err = 0;

        err = libnet_addr_parse(args, rtnl_route_get_family(rt_route), &addr);
        if (err != 0) {
                return err;
        }

        err = rtnl_route_set_pref_src(rt_route, addr);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to set preferred source address '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);
                goto FREE_ADDR;
        }

FREE_ADDR:
        nl_addr_put(addr);
        return err;
}

/*
 * Convert input_str to an unsigned integer with strtoul, then set it as the
 * route priority (metric) via rtnl_route_set_priority.
 */
/*H001*/
int libnet_route_parse_prio(struct rtnl_route *route, char *input_str)
{
        unsigned long numeric_val;

        if (parse_unsigned_field(input_str, UINT32_MAX, &numeric_val) != 0) {
                CNL_LOG_ERROR("Priority must be a valid decimal or hex integer\n");
                return -1;
        }
        rtnl_route_set_priority(route, numeric_val);
        return 0;
}

/*
 * Try to parse input_str first as a decimal/hex integer with strtoul; if that
 * fails, resolve it by name via rtnl_route_str2proto.  Then set the routing
 * protocol on the route via rtnl_route_set_protocol.
 */
/*H001*/
int libnet_route_parse_protocol(struct rtnl_route *route, char *input_str)
{
        unsigned long numeric_val;
        int protocol_id;

        if (parse_unsigned_field(input_str, UINT8_MAX, &numeric_val) != 0) {
                if (isdigit((unsigned char)input_str[0])) {
                        CNL_LOG_ERROR("Invalid routing protocol %s\n", input_str);
                        return -1;
                }
                if ((protocol_id = rtnl_route_str2proto(input_str)) < 0) {
                        CNL_LOG_ERROR("Routing protocol \"%s\" is not known to the kernel\n",
                                input_str);
                        return -1;
                }
        }
        else {
                protocol_id = numeric_val;
        }

        rtnl_route_set_protocol(route, protocol_id);
        return 0;
}

/*
 * Resolve input_str to a kernel routing scope constant via rtnl_str2scope,
 * then apply it to the route via rtnl_route_set_scope.
 */
int libnet_route_parse_scope(struct rtnl_route *route, char *input_str)
{
        int result_code;

        if ((result_code = rtnl_str2scope(input_str)) < 0) {
                CNL_LOG_ERROR("Routing scope identifier \"%s\" could not be resolved: %s (err=%d)\n",
                        input_str, nl_geterror(result_code), result_code);
                return -1;
        }
        rtnl_route_set_scope(route, result_code);
        return 0;
}

/*
 * Convert addr_str to a netlink address object using the route's address
 * family, then set it as the route source via rtnl_route_set_src.
 */
int libnet_route_parse_src(struct rtnl_route *rt_route, char *args)
{
        struct nl_addr *addr;
        int err = 0;

        err = libnet_addr_parse(args, rtnl_route_get_family(rt_route), &addr);
        if (err != 0) {
                return err;
        }

        err = rtnl_route_set_src(rt_route, addr);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to set source address '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);
                goto FREE_ADDR;
        }

FREE_ADDR:
        nl_addr_put(addr);
        return err;
}

/*
 * Try to parse input_str first as a decimal/hex integer with strtoul; if that
 * fails, resolve it by name via rtnl_route_str2table.  Then set the routing
 * table on the route via rtnl_route_set_table.
 */
/*H001*/
/*H004*/
int libnet_route_parse_table(struct rtnl_route *rt_route, char *input_str)
{
        unsigned long numeric_val;
        char *str_start;
        char *str_end;
        int table_id;
        int err = 0;

        /* Trim leading whitespace (tokens from strtok_r can have leading \t/\n) */
        str_start = input_str;
        while (*str_start == ' ' || *str_start == '\t' ||
               *str_start == '\n' || *str_start == '\r') {
                str_start++;
        }

        /* Trim trailing whitespace in-place to handle tokens from strtok_r
         * that may include newlines/spaces (e.g., "erouter\n" or "254\n") */
        str_end = str_start + strlen(str_start);
        while (str_end > str_start &&
               (*(str_end - 1) == ' ' || *(str_end - 1) == '\t' ||
                *(str_end - 1) == '\n' || *(str_end - 1) == '\r')) {
                str_end--;
        }
        *str_end = '\0';

        /* Check if string is empty after trimming (prevents whitespace-only being treated as 0) */
        if (*str_start == '\0') {
                CNL_LOG_ERROR("Empty table name after trimming whitespace\n");
                return EINVAL;
        }

        if (parse_unsigned_field(str_start, UINT32_MAX, &numeric_val) != 0) {
                table_id = libnet_route_table_id(str_start);
                if (table_id < 0) {
                        CNL_LOG_ERROR("Unknown table name %s\n", str_start);
                        return EINVAL;
                }
        }
        else {
                table_id = numeric_val;
        }

        rtnl_route_set_table(rt_route, table_id);
        return err;
}

/*
 * Resolve input_str to a kernel route type constant via nl_str2rtntype,
 * then apply it to the route via rtnl_route_set_type.
 */
int libnet_route_parse_type(struct rtnl_route *route, char *input_str)
{
        int result_code;

        if ((result_code = nl_str2rtntype(input_str)) < 0) {
                CNL_LOG_ERROR("Route type \"%s\" is not a recognised kernel type: %s (err=%d)\n",
                        input_str, nl_geterror(result_code), result_code);
        }

        if ((result_code = rtnl_route_set_type(route, result_code)) < 0) {
                CNL_LOG_ERROR("Setting the route type failed: %s (err=%d)\n",
                        nl_geterror(result_code), result_code);
        }
        return result_code;
}

/************** Rule helpers ******************/

struct rtnl_rule *libnet_rule_alloc(void)
{
        struct rtnl_rule *rt_rule;

        rt_rule = rtnl_rule_alloc();
        if (rt_rule == NULL) {
                CNL_LOG_ERROR("Failed to allocate rule object\n");
                return NULL;
        }

        return rt_rule;
}

struct nl_cache *libnet_rule_alloc_cache(struct nl_sock *socket)
{
        struct nl_cache *cache;
        int err = 0;

        err = rtnl_rule_alloc_cache(socket, AF_UNSPEC, &cache);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to allocate routing rule cache: %s (err=%d)\n",
                        nl_geterror(err), err);
                return NULL;
        }

        return cache;
}

/************** Neighbour helpers ******************/

struct rtnl_neigh *libnet_neigh_alloc(void)
{
        struct rtnl_neigh *rt_neigh;

        rt_neigh = rtnl_neigh_alloc();
        if (rt_neigh == NULL)
                CNL_LOG_ERROR("Failed to allocate neighbour object\n");
        return rt_neigh;
}

int libnet_neigh_parse_dst(struct rtnl_neigh *rt_neigh, char *args)
{
        int err = 0;
        struct nl_addr *nl_a;

        err = libnet_addr_parse(args, rtnl_neigh_get_family(rt_neigh), &nl_a);
        if (err != 0)
                return err;
        err = rtnl_neigh_set_dst(rt_neigh, nl_a);
        if (err < 0) {
                CNL_LOG_ERROR("Failed to set neighbour destination address '%s': %s (err=%d)\n",
                        args, nl_geterror(err), err);
                goto FREE_ADDR;
        }
FREE_ADDR:
        nl_addr_put(nl_a);
        return err;
}

int libnet_neigh_parse_dev(struct rtnl_neigh *rt_neigh,
                           struct nl_cache *link_cache, char *args)
{
        int err = ENOENT;
        int ival;

        ival = rtnl_link_name2i(link_cache, args);
        if (ival == 0) {
                CNL_LOG_ERROR("Neighbour device '%s' does not exist\n", args);
                return err;
        }
        rtnl_neigh_set_ifindex(rt_neigh, ival);
        err = 0;
        return err;
}
