#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "libnet_util.h"

#define THREAD_COUNT 8

static pthread_barrier_t barrier;

static void rewrite_names(const char *contents)
{
    FILE *file = fopen("/tmp/cnl-iproute2/rt_tables", "w");

    assert(file != NULL);
    assert(fputs(contents, file) >= 0);
    assert(fclose(file) == 0);
    usleep(10000);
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
    int i;

    assert(libnet_route_table_id("main") == 254);
    assert(libnet_route_table_id("MAIN") == 254);
    assert(libnet_route_table_id("compat") == 252);
    assert(libnet_route_table_id("definitely_missing") == -1);

    assert(pthread_barrier_init(&barrier, NULL, THREAD_COUNT) == 0);
    for (i = 0; i < THREAD_COUNT; i++)
        assert(pthread_create(&threads[i], NULL, lookup_initial, NULL) == 0);
    for (i = 0; i < THREAD_COUNT; i++)
        assert(pthread_join(threads[i], NULL) == 0);
    pthread_barrier_destroy(&barrier);

    rewrite_names("200 high004\n101 late004\n254 MAIN\n252 COMPAT\n");
    assert(libnet_route_table_id("high004") == 200);
    assert(libnet_route_table_id("late004") == 101);
    assert(libnet_route_table_id("main") == 254);
    assert(libnet_route_table_id("compat") == 252);

    rewrite_names("254 main\n252 compat\n");
    assert(libnet_route_table_id("high004") == -1);
    assert(libnet_route_table_id("late004") == -1);
    return 0;
}
