#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <netlink/addr.h>

#include "libnet.h"
#include "libnet_util.h"

#define THREAD_COUNT 8

static pthread_barrier_t barrier;
static pthread_barrier_t cancel_barrier;

static void rewrite_names(const char *contents)
{
    FILE *file = fopen("/etc/iproute2/rt_tables", "w");

    assert(file != NULL);
    assert(fputs(contents, file) >= 0);
    assert(fclose(file) == 0);
    usleep(10000);
}

static void rewrite_preserving_mtime(const char *contents)
{
    struct stat before;
    struct timespec times[2];
    FILE *file;

    assert(stat("/etc/iproute2/rt_tables", &before) == 0);
    file = fopen("/etc/iproute2/rt_tables", "w");
    assert(file != NULL);
    assert(fputs(contents, file) >= 0);
    assert(fclose(file) == 0);
    times[0] = before.st_atim;
    times[1] = before.st_mtim;
    assert(utimensat(AT_FDCWD, "/etc/iproute2/rt_tables", times, 0) == 0);
    usleep(10000);
}

static void mark_phase(const char *path)
{
    FILE *file = fopen(path, "w");

    assert(file != NULL);
    assert(fclose(file) == 0);
}

static void wait_for_phase(const char *path)
{
    while (access(path, F_OK) != 0)
        usleep(10000);
}

static void write_slow_names(void)
{
    FILE *file = fopen("/etc/iproute2/rt_tables", "w");
    int i;

    assert(file != NULL);
    for (i = 0; i < 20000; i++)
        assert(fprintf(file, "%u table_%d\n", 10000U + (unsigned)i,
                       i) >= 0);
    assert(fclose(file) == 0);
    usleep(10000);
}

static void *lookup_during_reload(void *arg)
{
    (void)arg;
    pthread_barrier_wait(&cancel_barrier);
    (void)libnet_route_table_id("table_19999");
    return NULL;
}

static void *lookup_initial(void *arg)
{
    int i;

    (void)arg;
    pthread_barrier_wait(&barrier);
    for (i = 0; i < 100; i++)
        assert(libnet_route_table_id("high004") == 100);
    return NULL;
}

/*H004*/
int main(void)
{
    pthread_t threads[THREAD_COUNT];
    pthread_t cancel_thread;
    void *cancel_result = NULL;
    char route_args[] =
        "-4 198.51.100.0/32 type blackhole table HIGH004";
    char rule_args[] =
        "-4 from 198.51.100.1/32 table high004 prio 12345";
    char long_comment[320];
    char oversized[160];
    char oversized_lookup[128];
    int i;

    assert(libnet_route_table_id("main") == 254);
    assert(libnet_route_table_id("MAIN") == 254);
    assert(libnet_route_table_id("compat") == 252);
    assert(libnet_route_table_id("definitely_missing") == -1);

    rewrite_preserving_mtime("200 high004\n");
    assert(libnet_route_table_id("high004") == 200);
    rewrite_names("100 high004\n");

    assert(pthread_barrier_init(&barrier, NULL, THREAD_COUNT) == 0);
    for (i = 0; i < THREAD_COUNT; i++)
        assert(pthread_create(&threads[i], NULL, lookup_initial, NULL) == 0);
    for (i = 0; i < THREAD_COUNT; i++)
        assert(pthread_join(threads[i], NULL) == 0);
    pthread_barrier_destroy(&barrier);

    assert(route_add(route_args) == CNL_STATUS_SUCCESS);
    assert(route_delete(route_args) == CNL_STATUS_SUCCESS);
    assert(rule_add(rule_args) == CNL_STATUS_SUCCESS);
    assert(rule_delete(rule_args) == CNL_STATUS_SUCCESS);

    rewrite_names("200 high004\n101 late004\n254 MAIN\n252 COMPAT\n");
    assert(libnet_route_table_id("high004") == 200);
    assert(libnet_route_table_id("late004") == 101);
    assert(libnet_route_table_id("main") == 254);
    assert(libnet_route_table_id("compat") == 252);

    memset(long_comment, ' ', sizeof(long_comment));
    long_comment[0] = '#';
    memcpy(long_comment + 280, "300 fragment_alias\n", 20);
    long_comment[280 + 20] = '\0';
    rewrite_names(long_comment);
    assert(libnet_route_table_id("fragment_alias") == -1);

    memset(long_comment, ' ', sizeof(long_comment));
    memcpy(long_comment, "200 retained_alias #", 20);
    long_comment[300] = '\n';
    long_comment[301] = '\0';
    rewrite_names(long_comment);
    assert(libnet_route_table_id("retained_alias") == 200);

    memset(oversized, 'a', sizeof(oversized));
    memcpy(oversized, "100 ", 4);
    oversized[4 + 128] = '\n';
    oversized[4 + 128 + 1] = '\0';
    rewrite_names(oversized);
    memset(oversized_lookup, 'a', sizeof(oversized_lookup) - 1);
    oversized_lookup[sizeof(oversized_lookup) - 1] = '\0';
    assert(libnet_route_table_id(oversized_lookup) == -1);

    write_slow_names();
    assert(pthread_barrier_init(&cancel_barrier, NULL, 2) == 0);
    assert(pthread_create(&cancel_thread, NULL, lookup_during_reload, NULL) ==
           0);
    pthread_barrier_wait(&cancel_barrier);
    usleep(1000);
    assert(pthread_cancel(cancel_thread) == 0);
    assert(pthread_join(cancel_thread, &cancel_result) == 0);
    assert(cancel_result == PTHREAD_CANCELED || cancel_result == NULL);
    pthread_barrier_destroy(&cancel_barrier);

    rewrite_names("254 main\n252 compat\n");
    assert(libnet_route_table_id("main") == 254);
    assert(libnet_route_table_id("high004") == -1);
    assert(libnet_route_table_id("late004") == -1);

    mark_phase("/tmp/cnl-iproute2/mapped-checked");
    wait_for_phase("/tmp/cnl-iproute2/remove-file");
    assert(libnet_route_table_id("main") == 254);
    assert(libnet_route_table_id("160") == 160);
    assert(libnet_route_table_id("compat") == 252);
    assert(libnet_route_table_id("high004") == -1);
    mark_phase("/tmp/cnl-iproute2/missing-checked");

    wait_for_phase("/tmp/cnl-iproute2/recreate-file");
    assert(libnet_route_table_id("high004") == 200);
    assert(libnet_route_table_id("late004") == 101);
    return 0;
}
