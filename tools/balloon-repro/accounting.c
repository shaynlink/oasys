// Compare page dispositions and the process footprint without booting a VM.
#include <Hypervisor/Hypervisor.h>
#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define MIB (1024UL * 1024)
#define SIZE (1024 * MIB)

static void check(kern_return_t status, const char *operation) {
    if (status != KERN_SUCCESS) {
        fprintf(stderr, "%s failed (0x%x)\n", operation, status);
        exit(EXIT_FAILURE);
    }
}

static void sample(const char *phase, char *region, size_t page) {
    struct rusage_info_v6 usage;
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V6, (rusage_info_t *)&usage) != 0) {
        perror("proc_pid_rusage");
        exit(EXIT_FAILURE);
    }

    // Only count this mapping. The global reusable page count includes unrelated apps.
    int flags[1024];
    size_t resident = 0, reusable = 0;
    for (size_t offset = 0; offset < SIZE;) {
        mach_vm_size_t count = sizeof(flags) / sizeof(flags[0]);
        if (count > (SIZE - offset) / page)
            count = (SIZE - offset) / page;
        check(mach_vm_page_range_query(mach_task_self(), (mach_vm_address_t)(region + offset),
                                       count * page, (mach_vm_address_t)flags, &count),
              "mach_vm_page_range_query");
        if (!count) {
            fprintf(stderr, "Empty page query\n");
            exit(EXIT_FAILURE);
        }
        for (size_t i = 0; i < count; ++i) {
            if (flags[i] & VM_PAGE_QUERY_PAGE_PRESENT)
                resident += page;
            if (flags[i] & VM_PAGE_QUERY_PAGE_REUSABLE)
                reusable += page;
        }
        offset += count * page;
    }
    printf("%-10s %12llu %12zu %12zu\n", phase, usage.ri_phys_footprint / MIB,
           resident / MIB, reusable / MIB);
}

static void advise(char *region, size_t block, int advice) {
    for (size_t offset = 0; offset < SIZE; offset += block) {
        if (madvise(region + offset, block, advice) != 0) {
            perror("madvise");
            exit(EXIT_FAILURE);
        }
    }
}

static void run(int hypervisor, size_t page, size_t block) {
    void *memory;
    if (hypervisor) {
        check(hv_vm_allocate(&memory, SIZE, HV_ALLOCATE_DEFAULT), "hv_vm_allocate");
    } else {
        memory = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (memory == MAP_FAILED) {
            perror("mmap");
            exit(EXIT_FAILURE);
        }
    }
    printf("\n%s, %zu KiB per call (values in MiB)\n",
           hypervisor ? "hv_vm_allocate" : "mmap", block / 1024);
    printf("%-10s %12s %12s %12s\n", "phase", "footprint", "resident", "reusable");
    for (size_t offset = 0; offset < SIZE; offset += page)
        ((volatile char *)memory)[offset] = 1;
    sample("touched", memory, page);
    advise(memory, block, MADV_FREE_REUSABLE);
    sample("reusable", memory, page);
    advise(memory, block, MADV_FREE_REUSE);
    sample("reuse", memory, page);

    if (hypervisor) {
        check(hv_vm_deallocate(memory, SIZE), "hv_vm_deallocate");
    } else if (munmap(memory, SIZE) != 0) {
        perror("munmap");
        exit(EXIT_FAILURE);
    }
}

int main(void) {
    size_t page = getpagesize();
    for (size_t block = page; block <= 2 * page; block *= 2) {
        run(0, page, block);
        run(1, page, block);
    }
    return 0;
}
