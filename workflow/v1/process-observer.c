#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A separate file for birth and normal teardown lets the collector reject
 * exec/fork collisions, abrupt exits, partial flushes and reused PIDs. */
static void stamp(const char *phase)
{
    if (!getenv("ORDERFILE_OBSERVE"))
        return;
    char path[128], statbuf[4096];
    snprintf(path, sizeof(path), "/of-output/%d.%s", (int)getpid(), phase);
    FILE *source = fopen("/of-proc/self/stat", "r");
    if (!source || !fgets(statbuf, sizeof(statbuf), source))
        abort();
    fclose(source);
    FILE *out = fopen(path, "wx");
    if (!out || fputs(statbuf, out) < 0 || fclose(out))
        abort();
}
static void fork_birth(void) { stamp("fork"); }
__attribute__((constructor)) static void initialize(void)
{
    if (pthread_atfork(NULL, NULL, fork_birth))
        abort();
    stamp("start");
}
__attribute__((destructor)) static void finish(void) { stamp("end"); }
