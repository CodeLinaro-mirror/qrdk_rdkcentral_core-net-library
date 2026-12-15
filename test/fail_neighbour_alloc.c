#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <netlink/cache.h>
#include <netlink/socket.h>

struct rtnl_neigh;
extern char *__strdup(const char *);

static int neigh_cache_ready;
static unsigned int address_copy_count;

static int fault_is(const char *name)
{
    const char *fault = getenv("CNL_NEIGHBOUR_FAULT");

    return fault != NULL && strcmp(fault, name) == 0;
}

/*H006*/
int rtnl_link_alloc_cache(struct nl_sock *socket, int family,
                          struct nl_cache **cache)
{
    static int (*real_alloc)(struct nl_sock *, int, struct nl_cache **) = NULL;

    if (fault_is("link_cache")) {
        if (cache != NULL)
            *cache = NULL;
        return -ENOMEM;
    }
    if (real_alloc == NULL)
        real_alloc = dlsym(RTLD_NEXT, "rtnl_link_alloc_cache");
    return real_alloc(socket, family, cache);
}

/*H006*/
int rtnl_neigh_alloc_cache(struct nl_sock *socket,
                           struct nl_cache **cache)
{
    static int (*real_alloc)(struct nl_sock *, struct nl_cache **) = NULL;
    int result;

    if (fault_is("neigh_cache")) {
        if (cache != NULL)
            *cache = NULL;
        return -ENOMEM;
    }
    if (real_alloc == NULL)
        real_alloc = dlsym(RTLD_NEXT, "rtnl_neigh_alloc_cache");
    result = real_alloc(socket, cache);
    if (result >= 0 && cache != NULL && *cache != NULL)
        neigh_cache_ready = 1;
    return result;
}

/*H006*/
int rtnl_neigh_alloc_cache_flags(struct nl_sock *socket,
                                 struct nl_cache **cache, unsigned int flags)
{
    static int (*real_alloc)(struct nl_sock *, struct nl_cache **,
                             unsigned int) = NULL;
    int result;

    if (fault_is("neigh_cache")) {
        if (cache != NULL)
            *cache = NULL;
        return -ENOMEM;
    }
    if (real_alloc == NULL)
        real_alloc = dlsym(RTLD_NEXT, "rtnl_neigh_alloc_cache_flags");
    result = real_alloc(socket, cache, flags);
    if (result >= 0 && cache != NULL && *cache != NULL)
        neigh_cache_ready = 1;
    return result;
}

/*H006*/
struct rtnl_neigh *rtnl_neigh_alloc(void)
{
    static struct rtnl_neigh *(*real_alloc)(void) = NULL;

    if (fault_is("neigh_object") && neigh_cache_ready)
        return NULL;
    if (real_alloc == NULL)
        real_alloc = dlsym(RTLD_NEXT, "rtnl_neigh_alloc");
    return real_alloc();
}

/*H006*/
char *strdup(const char *value)
{
    int is_address = strncmp(value, "192.0.2.", 8) == 0;

    if (fault_is("second_entry_copy") && is_address)
        address_copy_count++;
    if ((fault_is("local_copy") &&
         is_address) ||
        (fault_is("mac_copy") && strchr(value, ':') != NULL) ||
        (fault_is("ifname_copy") && strcmp(value, "h006if0") == 0) ||
        (fault_is("second_entry_copy") &&
         address_copy_count == 2)) {
        errno = ENOMEM;
        return NULL;
    }
    return __strdup(value);
}
