#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <elf.h>
#include <inttypes.h>
#include <link.h>
#include <pthread.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NI __attribute__((no_instrument_function))
#define CAPACITY 32768u
#define SLOTS 65536u
#define CACHE_SIZE 256u

struct identity {
    uintptr_t bias;
    unsigned bid_len;
    unsigned char bid[64];
};

struct record {
    uintptr_t pc;
    struct identity module;
    unsigned ready;
};

struct mapping {
    uintptr_t begin, size;
    const struct link_map *loader_map;
    char name[PATH_MAX];
    struct identity module;
    unsigned ready;
};

struct owner {
    uintptr_t pc, begin, size;
    unsigned matches;
    struct identity module;
};

static uintptr_t seen[SLOTS];
static struct record records[CAPACITY];
static struct mapping cache[CACHE_SIZE];
static unsigned count, dropped, active, stopped, cached;

static NI void build_id(const struct dl_phdr_info *source, struct identity *owner)
{
    for (unsigned i = 0; i < source->dlpi_phnum; ++i) {
        const ElfW(Phdr) *h = source->dlpi_phdr + i;
        if (h->p_type != PT_NOTE)
            continue;
        const unsigned char *cursor = (const unsigned char *)(source->dlpi_addr + h->p_vaddr);
        size_t left = h->p_filesz;
        while (left >= sizeof(ElfW(Nhdr))) {
            ElfW(Nhdr) note;
            memcpy(&note, cursor, sizeof(note));
            cursor += sizeof(note);
            left -= sizeof(note);
            if (note.n_namesz > left || note.n_descsz > left)
                break;
            size_t names = ((size_t)note.n_namesz + 3) & ~(size_t)3;
            size_t desc = ((size_t)note.n_descsz + 3) & ~(size_t)3;
            if (names > left || desc > left - names)
                break;
            if (note.n_type == NT_GNU_BUILD_ID && note.n_namesz == 4 && !memcmp(cursor, "GNU", 4)
                && note.n_descsz && note.n_descsz <= sizeof(owner->bid)) {
                memcpy(owner->bid, cursor + names, note.n_descsz);
                owner->bid_len = note.n_descsz;
                return;
            }
            cursor += names + desc;
            left -= names + desc;
        }
    }
}

static NI int find_owner(struct dl_phdr_info *source, size_t unused, void *opaque)
{
    (void)unused;
    struct owner *owner = opaque;
    uintptr_t end = owner->pc & ~(uintptr_t)1;
    for (unsigned i = 0; i < source->dlpi_phnum; ++i) {
        const ElfW(Phdr) *h = source->dlpi_phdr + i;
        uintptr_t begin = source->dlpi_addr + h->p_vaddr;
        if (h->p_type != PT_LOAD || !(h->p_flags & PF_X) || end < 4
            || end - 4 < begin || end - begin > h->p_filesz)
            continue;
        ++owner->matches;
        owner->begin = begin;
        owner->size = h->p_filesz;
        owner->module.bias = source->dlpi_addr;
        build_id(source, &owner->module);
    }
    return 0;
}

static NI struct identity resolve(uintptr_t pc)
{
    Dl_info info;
    struct link_map *loader_map = NULL;
    uintptr_t end = pc & ~(uintptr_t)1;
    /* Revalidate the loader object before using a possibly recycled address. */
    if (dladdr1((void *)(end - 4), &info, (void **)&loader_map, RTLD_DL_LINKMAP) && loader_map) {
        unsigned limit = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
        for (unsigned i = 0; i < limit && i < CACHE_SIZE; ++i) {
            const struct mapping *entry = &cache[i];
            if (__atomic_load_n(&entry->ready, __ATOMIC_ACQUIRE)
                && end - 4 >= entry->begin && end - entry->begin <= entry->size
                && entry->loader_map == loader_map && entry->module.bias == loader_map->l_addr
                && !strcmp(entry->name, loader_map->l_name))
                return entry->module;
        }
    }

    struct owner owner = {.pc = pc};
    dl_iterate_phdr(find_owner, &owner);
    if (owner.matches != 1 || !owner.module.bid_len)
        return (struct identity){0};
    if (loader_map && strlen(loader_map->l_name) < sizeof(cache[0].name)) {
        unsigned slot = __atomic_fetch_add(&cached, 1, __ATOMIC_RELAXED);
        if (slot < CACHE_SIZE) {
            struct mapping *entry = &cache[slot];
            entry->begin = owner.begin;
            entry->size = owner.size;
            entry->loader_map = loader_map;
            strcpy(entry->name, loader_map->l_name);
            entry->module = owner.module;
            __atomic_store_n(&entry->ready, 1, __ATOMIC_RELEASE);
        }
    }
    return owner.module;
}

NI void __cyg_profile_func_enter_bare(void);

NI void __cyg_profile_func_enter_bare(void)
{
    if (__atomic_load_n(&stopped, __ATOMIC_SEQ_CST))
        return;
    __atomic_add_fetch(&active, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&stopped, __ATOMIC_SEQ_CST))
        goto done;
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    uintptr_t key = pc & ~(uintptr_t)1;
    if (key < 4)
        goto failed;
    unsigned slot = (unsigned)((key >> 1) * 2654435761u) & (SLOTS - 1);
    for (unsigned i = 0; i < SLOTS; ++i, slot = (slot + 1) & (SLOTS - 1)) {
        uintptr_t old = __atomic_load_n(&seen[slot], __ATOMIC_SEQ_CST);
        if (!old && __atomic_compare_exchange_n(&seen[slot], &old, key, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            unsigned index = __atomic_fetch_add(&count, 1, __ATOMIC_SEQ_CST);
            if (index < CAPACITY) {
                records[index].pc = pc;
                records[index].module = resolve(pc);
                __atomic_store_n(&records[index].ready, 1, __ATOMIC_RELEASE);
                goto done;
            }
            goto failed;
        }
        if (old == key)
            goto done;
    }
failed:
    __atomic_add_fetch(&dropped, 1, __ATOMIC_SEQ_CST);
done:
    __atomic_sub_fetch(&active, 1, __ATOMIC_SEQ_CST);
}

/* The child starts a new PID stream. Parent addresses must never be replayed. */
static NI void child_reset(void)
{
    unsigned n = count, mappings = cached;
    for (unsigned i = 0; i < n && i < CAPACITY; ++i)
        records[i].ready = 0;
    for (unsigned i = 0; i < mappings && i < CACHE_SIZE; ++i)
        cache[i].ready = 0;
    count = dropped = active = stopped = cached = 0;
    memset(seen, 0, sizeof(seen));
}

static NI __attribute__((constructor)) void register_fork(void)
{
    if (pthread_atfork(NULL, NULL, child_reset))
        abort();
}

static NI __attribute__((destructor)) void export_records(void)
{
    const char *path = getenv("ORDERFILE_ENTRY_PROCESS_PATH");
    if (!path)
        return;
    __atomic_store_n(&stopped, 1, __ATOMIC_SEQ_CST);
    /* A concurrent producer may be waiting for the loader lock. Reject the
       incomplete stream instead of waiting for it inside a DSO destructor. */
    unsigned incomplete = __atomic_load_n(&active, __ATOMIC_SEQ_CST) != 0;
    char filename[PATH_MAX];
    const char *marker = strstr(path, "%p");
    if (marker) {
        int size = snprintf(filename, sizeof(filename), "%.*s%d%s",
                            (int)(marker - path), path, (int)getpid(), marker + 2);
        if (size < 0 || (size_t)size >= sizeof(filename))
            abort();
        path = filename;
    }
    FILE *stream = fopen(path, "wx");
    if (!stream)
        return;
    unsigned n = __atomic_load_n(&count, __ATOMIC_SEQ_CST);
    fprintf(stream, "ENTRY_PROCESSv1 %d %u %u\n", (int)getpid(), n,
            __atomic_load_n(&dropped, __ATOMIC_SEQ_CST) + incomplete);
    unsigned invalid = 0;
    for (unsigned i = 0; i < n && i < CAPACITY; ++i) {
        const struct record *record = &records[i];
        if (!__atomic_load_n(&record->ready, __ATOMIC_ACQUIRE) || !record->module.bid_len) {
            ++invalid;
            fprintf(stream, "%u 0 0 \n", i);
            continue;
        }
        fprintf(stream, "%u %" PRIxPTR " %" PRIxPTR " ", i, record->pc, record->module.bias);
        for (unsigned j = 0; j < record->module.bid_len; ++j)
            fprintf(stream, "%02x", record->module.bid[j]);
        fputc('\n', stream);
    }
    fprintf(stream, "END %u\n", invalid);
    fclose(stream);
}
