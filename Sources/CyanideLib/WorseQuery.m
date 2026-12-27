/*
 * Adapted from forcequitOS/worse_query by Taj C (forcequit).
 * Copyright (C) 2026 Taj C.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#import "WorseQuery.h"
#include <dlfcn.h>
#include <stdlib.h>
#include <xpc/xpc.h>
#include <sys/stat.h>

typedef void *(*container_query_create_fn)(void);
typedef void (*container_query_set_class_fn)(void *, uint64_t);
typedef void (*container_query_set_identifiers_fn)(void *, xpc_object_t);
typedef void (*container_query_set_flags_fn)(void *, uint64_t);
typedef void (*container_query_set_part_fn)(void *, uint64_t);
typedef void *(*container_query_get_single_result_fn)(void *);
typedef void (*container_query_free_fn)(void *);
typedef char *(*container_copy_sandbox_token_fn)(void *);
typedef int64_t (*sandbox_extension_consume_fn)(const char *);
typedef int (*sandbox_extension_release_fn)(int64_t);

static void restoreCachesDirectory(NSString *group) {
    NSFileManager *manager = NSFileManager.defaultManager;
    NSURL *root = [manager containerURLForSecurityApplicationGroupIdentifier:group];
    if (!root) return;
    NSURL *caches = [root URLByAppendingPathComponent:@"Library/Caches"];
    [manager removeItemAtURL:caches error:nil];
    [manager createDirectoryAtURL:caches withIntermediateDirectories:YES attributes:nil error:nil];
}

int64_t atria_worse_query(const char *targetCString, const char *groupCString, bool alternateFlags, bool createDirectory) {
    if (!targetCString || !groupCString) return -254;
    NSString *target = [NSString stringWithUTF8String:targetCString];
    NSString *group = [NSString stringWithUTF8String:groupCString];
    if (!target || !group) return -254;
    if (!createDirectory) {
        struct stat info;
        if (lstat(target.fileSystemRepresentation, &info) != 0) return -255;
    }

    NSFileManager *manager = NSFileManager.defaultManager;
    NSURL *root = [manager containerURLForSecurityApplicationGroupIdentifier:group];
    if (!root) return -1;
    NSString *caches = [[root URLByAppendingPathComponent:@"Library/Caches"] path];

    void *library = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!library) return -2;

    container_query_create_fn createQuery = (container_query_create_fn)dlsym(library, "container_query_create");
    container_query_set_class_fn setClass = (container_query_set_class_fn)dlsym(library, "container_query_set_class");
    container_query_set_identifiers_fn setIdentifiers = (container_query_set_identifiers_fn)dlsym(library, "container_query_set_group_identifiers");
    container_query_set_flags_fn setFlags = (container_query_set_flags_fn)dlsym(library, "container_query_operation_set_flags");
    container_query_set_part_fn setPart = (container_query_set_part_fn)dlsym(library, "container_query_operation_set_part");
    container_query_get_single_result_fn getResult = (container_query_get_single_result_fn)dlsym(library, "container_query_get_single_result");
    container_query_free_fn freeQuery = (container_query_free_fn)dlsym(library, "container_query_free");
    container_copy_sandbox_token_fn copyToken = (container_copy_sandbox_token_fn)dlsym(library, "container_copy_sandbox_token");
    sandbox_extension_consume_fn consume = (sandbox_extension_consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!createQuery || !setClass || !setIdentifiers || !setFlags || !setPart || !getResult || !freeQuery || !copyToken || !consume) {
        dlclose(library);
        return -2;
    }

    void *query = createQuery();
    if (!query) { dlclose(library); return -3; }
    xpc_object_t identifier = xpc_string_create(group.UTF8String);
    setClass(query, 7);
    setIdentifiers(query, identifier);
    setPart(query, 3);
    setFlags(query, alternateFlags ? 0x0000000800000000ULL : 0x0000008000000000ULL);

    [manager removeItemAtPath:caches error:nil];
    if (![manager createSymbolicLinkAtPath:caches withDestinationPath:target error:nil]) {
        freeQuery(query);
        dlclose(library);
        restoreCachesDirectory(group);
        return -4;
    }

    void *result = getResult(query);
    if (!result) {
        freeQuery(query);
        dlclose(library);
        restoreCachesDirectory(group);
        return -5;
    }
    char *token = copyToken(result);
    int64_t handle = token ? consume(token) : -6;
    if (token) free(token);
    freeQuery(query);
    dlclose(library);
    restoreCachesDirectory(group);
    return handle;
}

void atria_worse_query_release(int64_t handle) {
    if (handle < 0) return;
    sandbox_extension_release_fn release = (sandbox_extension_release_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
    if (release) release(handle);
}
