//
//  SystemDataCleanup.m
//  Cyanide
//
//  Removes Cyanide/Terminus leftovers from system paths that iOS reports as
//  System Data:
//    • SpringBoard's tmp/CyanideMaterials-* recipe folders, which Cyanide
//      creates on every material apply and previously leaked across app runs
//    • CrashReporter logs under the three roots Cleaner also allows
//    • stale .cyanide.tmp files left by interrupted system-file writes
//    • the stale vphone SpringBoard bridge socket when it is not in use
//
//  Access ladder: launchd root session (Terminus/KRW) → existing full
//  filesystem sandbox extension → SpringBoard-issued extension → worse_query →
//  hotd0g. Only allowlisted roots are touched; symlinks are never followed.
//

#import "SystemDataCleanup.h"
#import "SettingsViewController.h"
#import "FBAppContainers.h"
#import "RemoteCall.h"
#import "LogTextView.h"
#import "kexploit_opa334.h"
#import "WorseQuery.h"
#import "Hotd0gShim.h"

#import <dirent.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <stdarg.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

static NSString * const kSDCContainerParent = @"/private/var/mobile/Containers/Data/Application";
static NSString * const kSDCMetadataName = @".com.apple.mobile_container_manager.metadata.plist";
static NSString * const kSDCSpringBoardID = @"com.apple.springboard";
static NSString * const kSDCMaterialPrefix = @"CyanideMaterials-";
static NSString * const kSDCSocketPath =
    @"/private/var/mobile/Library/Caches/com.zeroxjf.cyanide.vphone-springboard.sock";
static NSString * const kSDCCallServicesDir =
    @"/private/var/mobile/Library/CallServices/Greetings/default";
static NSString * const kSDCTelephonyCacheRoot = @"/private/var/mobile/Library/Caches";
static NSString * const kSDCLaunchdDir = @"/private/var/db/com.apple.xpc.launchd";
static NSString * const kSDCConfigurationProfilesDir =
    @"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles";

static volatile int gSDCScheduled = 0;
static volatile int gSDCFactoryReset = 0;

typedef struct {
    NSUInteger removed;
    NSUInteger failures;
    NSUInteger materials;
    unsigned long long bytes;
} SDCStats;

static void sdc_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void sdc_log(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    log_user("%s", buf);
}

static NSArray<NSString *> *sdc_crash_roots(void)
{
    return @[
        @"/private/var/mobile/Library/Logs/CrashReporter",
        @"/private/var/logs/CrashReporter",
        @"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/Library/Logs/CrashReporter",
    ];
}

static BOOL sdc_is_dir_no_follow(NSString *path, struct stat *out)
{
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0) return NO;
    if (out) *out = st;
    return S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode);
}

static BOOL sdc_path_strictly_inside(NSString *path, NSString *root)
{
    if (!path.length || !root.length) return NO;
    NSString *p = path.stringByStandardizingPath;
    NSString *r = root.stringByStandardizingPath;
    if (!p.length || !r.length || [r isEqualToString:@"/"]) return NO;
    return [p hasPrefix:[r stringByAppendingString:@"/"]] && p.length > r.length + 1;
}

#pragma mark - SpringBoard container discovery

static NSString *sdc_canonical_path(NSString *path)
{
    if (!path.length) return nil;
    NSString *p = path.stringByStandardizingPath;
    if ([p isEqualToString:@"/var"] || [p hasPrefix:@"/var/"])
        p = [@"/private" stringByAppendingString:p];
    return p;
}

static BOOL sdc_container_identifier_is_springboard(NSString *container, BOOL viaRoot)
{
    NSString *meta = [container stringByAppendingPathComponent:kSDCMetadataName];
    NSData *data = [NSData dataWithContentsOfFile:meta];
    if (!data && viaRoot) data = settings_root_read_file(meta, 64 * 1024, NULL, NULL);
    if (!data.length) return NO;
    id plist = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    if (![plist isKindOfClass:NSDictionary.class]) return NO;
    id ident = plist[@"MCMMetadataIdentifier"];
    return [ident isKindOfClass:NSString.class] &&
           [ident caseInsensitiveCompare:kSDCSpringBoardID] == NSOrderedSame;
}

// MobileContainerManager can enumerate app data containers without touching
// the filesystem, which avoids scanning hundreds of UUID folders over launchd.
static NSString *sdc_find_springboard_mcm(void)
{
    typedef void *(*cq_create_fn)(void);
    typedef void (*cq_set_u64_fn)(void *, uint64_t);
    typedef bool (*cq_iterate_fn)(void *, bool (^)(void *));
    typedef void (*cq_free_fn)(void *);
    typedef const char *(*co_get_path_fn)(void *);
    typedef const char *(*co_get_id_fn)(void *);

    static NSString *cached = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
        if (!mgr) return;
        cq_create_fn create = (cq_create_fn)dlsym(mgr, "container_query_create");
        cq_set_u64_fn setClass = (cq_set_u64_fn)dlsym(mgr, "container_query_set_class");
        cq_iterate_fn iterate = (cq_iterate_fn)dlsym(mgr, "container_query_iterate_results_sync");
        cq_free_fn freeQuery = (cq_free_fn)dlsym(mgr, "container_query_free");
        co_get_path_fn getPath = (co_get_path_fn)dlsym(mgr, "container_object_get_path");
        co_get_id_fn getIdent = (co_get_id_fn)dlsym(mgr, "container_object_get_identifier");
        if (!getIdent) getIdent = (co_get_id_fn)dlsym(mgr, "container_result_get_identifier");
        if (!create || !setClass || !iterate || !freeQuery || !getPath) {
            dlclose(mgr);
            return;
        }
        __block NSString *found = nil;
        for (uint64_t cls = 0; cls <= 14 && !found; cls++) {
            void *query = create();
            if (!query) continue;
            setClass(query, cls);
            @try {
                iterate(query, ^bool(void *object) {
                    if (!object || found) return false;
                    const char *path = getPath(object);
                    if (!path || !path[0]) return true;
                    NSString *p = sdc_canonical_path([NSString stringWithUTF8String:path]);
                    if (!p.length) return true;
                    if (![p hasPrefix:[kSDCContainerParent stringByAppendingString:@"/"]]) return true;
                    BOOL isSB = NO;
                    if (getIdent) {
                        const char *ident = getIdent(object);
                        if (ident && ident[0])
                            isSB = (strcasecmp(ident, kSDCSpringBoardID.UTF8String) == 0);
                    }
                    if (!isSB && sdc_container_identifier_is_springboard(p, NO)) isSB = YES;
                    if (isSB) {
                        found = p;
                        return false;
                    }
                    return true;
                });
            } @catch (NSException *ex) {
                (void)ex;
            }
            freeQuery(query);
        }
        dlclose(mgr);
        if (found) cached = found;
    });
    if (cached.length && sdc_container_identifier_is_springboard(cached, NO)) return cached;
    return cached;
}

static NSString *sdc_find_springboard_local(void)
{
    NSString *mcm = sdc_find_springboard_mcm();
    if (mcm.length && sdc_container_identifier_is_springboard(mcm, NO)) return mcm;
    NSArray<NSString *> *names = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kSDCContainerParent
                                                                                  error:nil];
    for (NSString *name in names) {
        NSString *dir = [kSDCContainerParent stringByAppendingPathComponent:name];
        if (sdc_container_identifier_is_springboard(dir, NO)) return dir;
    }
    return nil;
}

static NSString *sdc_find_springboard_root(void)
{
    NSString *mcm = sdc_find_springboard_mcm();
    if (mcm.length && sdc_container_identifier_is_springboard(mcm, YES)) return mcm;
    // Fallback: one time-bounded launchd root pass over container metadata.
    NSString *err = nil;
    NSString *dir = settings_root_find_container(kSDCContainerParent, kSDCSpringBoardID,
                                                 8.0, &err);
    if (!dir.length && err.length)
        sdc_log("[SYSData] SpringBoard container lookup: %s\n", err.UTF8String);
    return dir.length ? dir : nil;
}

#pragma mark - Local (in-process) cleanup

// Deletes `path` (strictly inside `root`) without following symlinks.
static BOOL sdc_local_delete_tree(NSString *path, NSString *root, NSUInteger depth,
                                  SDCStats *stats, uint64_t deadlineNs)
{
    if (!stats || clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) >= deadlineNs) return NO;
    if (stats->removed >= 6000) return NO;
    NSString *std = path.stringByStandardizingPath;
    NSString *r = root.stringByStandardizingPath;
    if (!sdc_path_strictly_inside(std, r)) { stats->failures++; return NO; }
    struct stat st;
    if (lstat(std.fileSystemRepresentation, &st) != 0) {
        if (errno == ENOENT) return YES;
        stats->failures++;
        return NO;
    }
    if (S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
        if (depth >= 16) { stats->failures++; return NO; }
        int fd = open(std.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) { stats->failures++; return NO; }
        struct stat fst;
        if (fstat(fd, &fst) != 0 || fst.st_dev != st.st_dev || fst.st_ino != st.st_ino) {
            close(fd);
            stats->failures++;
            return NO;
        }
        DIR *dir = fdopendir(fd);
        if (!dir) { close(fd); stats->failures++; return NO; }
        NSMutableArray<NSString *> *names = [NSMutableArray array];
        struct dirent *ent;
        while ((ent = readdir(dir))) {
            if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
            NSString *n = [[NSString alloc] initWithBytes:ent->d_name
                                                   length:strlen(ent->d_name)
                                                 encoding:NSUTF8StringEncoding];
            if (!n || [n containsString:@"/"]) continue;
            if (names.count >= 2048) { stats->failures++; break; }
            [names addObject:n];
        }
        closedir(dir);
        BOOL clean = YES;
        for (NSString *n in names) {
            if (!sdc_local_delete_tree([std stringByAppendingPathComponent:n], r,
                                       depth + 1, stats, deadlineNs))
                clean = NO;
        }
        if (!clean) return NO;
        if (rmdir(std.fileSystemRepresentation) == 0) {
            stats->removed++;
            return YES;
        }
        if (errno == ENOENT) return YES;
        stats->failures++;
        return NO;
    }
    if (unlink(std.fileSystemRepresentation) == 0) {
        stats->removed++;
        if (S_ISREG(st.st_mode) && st.st_size > 0)
            stats->bytes += (unsigned long long)st.st_size;
        return YES;
    }
    if (errno == ENOENT) return YES;
    stats->failures++;
    return NO;
}

static void sdc_local_delete_children(NSString *dirPath, BOOL onlyCyanideTmp,
                                      SDCStats *stats, BOOL countMaterials,
                                      uint64_t deadlineNs)
{
    struct stat st;
    if (!sdc_is_dir_no_follow(dirPath, &st)) return;
    DIR *dir = opendir(dirPath.fileSystemRepresentation);
    if (!dir) return;
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
        NSString *n = [[NSString alloc] initWithBytes:ent->d_name
                                               length:strlen(ent->d_name)
                                             encoding:NSUTF8StringEncoding];
        if (!n || [n containsString:@"/"]) continue;
        if (onlyCyanideTmp && ![n hasSuffix:@".cyanide.tmp"]) continue;
        if (names.count >= 2048) break;
        [names addObject:n];
    }
    closedir(dir);
    for (NSString *n in names) {
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) >= deadlineNs) break;
        NSString *path = [dirPath stringByAppendingPathComponent:n];
        if (sdc_local_delete_tree(path, dirPath, 0, stats, deadlineNs) && countMaterials)
            stats->materials++;
    }
}

static void sdc_local_cleanup_springboard_materials(SystemDataCleanupMode mode, SDCStats *stats,
                                                   uint64_t deadlineNs)
{
    NSString *container = sdc_find_springboard_local();
    if (!container.length) {
        sdc_log("[SYSData] SpringBoard data container not found locally.\n");
        return;
    }
    NSString *tmp = [container stringByAppendingPathComponent:@"tmp"];
    struct stat st;
    if (!sdc_is_dir_no_follow(tmp, &st)) return;
    DIR *dir = opendir(tmp.fileSystemRepresentation);
    if (!dir) return;
    NSMutableArray<NSDictionary *> *folders = [NSMutableArray array];
    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (strncmp(ent->d_name, kSDCMaterialPrefix.UTF8String, kSDCMaterialPrefix.length) != 0) continue;
        NSString *name = [NSString stringWithUTF8String:ent->d_name];
        if (!name.length) continue;
        NSString *path = [tmp stringByAppendingPathComponent:name];
        struct stat fst;
        if (lstat(path.fileSystemRepresentation, &fst) != 0) continue;
        [folders addObject:@{ @"name": name, @"path": path,
                              @"mtime": @(fst.st_mtimespec.tv_sec),
                              @"nsec": @(fst.st_mtimespec.tv_nsec) }];
    }
    closedir(dir);
    [folders sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSInteger am = [a[@"mtime"] integerValue], bm = [b[@"mtime"] integerValue];
        if (am != bm) return am > bm ? NSOrderedAscending : NSOrderedDescending;
        NSInteger an = [a[@"nsec"] integerValue], bn = [b[@"nsec"] integerValue];
        if (an != bn) return an > bn ? NSOrderedAscending : NSOrderedDescending;
        return [a[@"name"] compare:b[@"name"]];
    }];
    NSUInteger start = (mode == SystemDataCleanupModeApply && folders.count > 0) ? 1 : 0;
    for (NSUInteger i = start; i < folders.count; i++) {
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) >= deadlineNs) break;
        if (sdc_local_delete_tree(folders[i][@"path"], tmp, 0, stats, deadlineNs))
            stats->materials++;
    }
    sdc_log("[SYSData] SpringBoard materials: %lu folder(s), removed %lu.\n",
            (unsigned long)folders.count, (unsigned long)stats->materials);
}

static void sdc_local_cleanup_temps(SDCStats *stats, uint64_t deadlineNs)
{
    sdc_local_delete_children(kSDCCallServicesDir, YES, stats, NO, deadlineNs);
    // TelephonyUI-<version> cache folders may each hold .<digit>.png.cyanide.tmp.
    NSArray<NSString *> *cacheNames =
        [NSFileManager.defaultManager contentsOfDirectoryAtPath:kSDCTelephonyCacheRoot error:nil];
    for (NSString *name in cacheNames) {
        if (![name hasPrefix:@"TelephonyUI-"]) continue;
        NSString *dir = [kSDCTelephonyCacheRoot stringByAppendingPathComponent:name];
        sdc_local_delete_children(dir, YES, stats, NO, deadlineNs);
    }
    NSString *launchdTmp = [kSDCLaunchdDir stringByAppendingPathComponent:@"disabled.plist.cyanide.tmp"];
    if (sdc_path_strictly_inside(launchdTmp, kSDCLaunchdDir))
        sdc_local_delete_tree(launchdTmp, kSDCLaunchdDir, 0, stats, deadlineNs);
    NSString *supTmp = [kSDCConfigurationProfilesDir
                        stringByAppendingPathComponent:@"CloudConfigurationDetails.plist.cyanide.tmp"];
    if (sdc_path_strictly_inside(supTmp, kSDCConfigurationProfilesDir))
        sdc_local_delete_tree(supTmp, kSDCConfigurationProfilesDir, 0, stats, deadlineNs);
}

static void sdc_local_cleanup_socket(SystemDataCleanupMode mode, SDCStats *stats, uint64_t deadlineNs)
{
    if (mode != SystemDataCleanupModeFactoryReset && remote_call_uses_vphone_bridge()) return;
    struct stat st;
    if (lstat(kSDCSocketPath.fileSystemRepresentation, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) return;
    if (unlink(kSDCSocketPath.fileSystemRepresentation) == 0) {
        stats->removed++;
    } else if (errno != ENOENT) {
        stats->failures++;
    }
}

static void sdc_local_cleanup(SystemDataCleanupMode mode, SDCStats *stats)
{
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) + 15ull * NSEC_PER_SEC;
    sdc_local_cleanup_springboard_materials(mode, stats, deadline);
    for (NSString *root in sdc_crash_roots()) {
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) >= deadline) break;
        if (sdc_is_dir_no_follow(root, NULL))
            sdc_local_delete_children(root, NO, stats, NO, deadline);
    }
    sdc_local_cleanup_temps(stats, deadline);
    sdc_local_cleanup_socket(mode, stats, deadline);
}

#pragma mark - Root (launchd) cleanup

static void sdc_root_delete_exact(NSString *parent, NSString *fileName, SDCStats *stats)
{
    if (!parent.length || !fileName.length) return;
    NSString *path = [parent stringByAppendingPathComponent:fileName];
    if (!sdc_path_strictly_inside(path, parent)) return;
    NSString *err = nil;
    if (!settings_root_delete_file(path, parent, &err)) {
        if (![err containsString:@"No such file"]) stats->failures++;
    } else {
        stats->removed++;
    }
}

static void sdc_root_cleanup_springboard_materials(SystemDataCleanupMode mode, SDCStats *stats)
{
    NSString *container = sdc_find_springboard_root();
    if (!container.length) {
        sdc_log("[SYSData] SpringBoard data container not found as root.\n");
        return;
    }
    NSString *tmp = [container stringByAppendingPathComponent:@"tmp"];
    BOOL incomplete = NO;
    NSString *err = nil;
    NSArray<NSDictionary *> *entries =
        settings_root_list_directory(tmp, &incomplete, &err);
    if (!entries) {
        sdc_log("[SYSData] SpringBoard tmp list failed: %s\n",
                (err ? err : @"unknown").UTF8String);
        return;
    }
    NSMutableArray<NSDictionary *> *folders = [NSMutableArray array];
    for (NSDictionary *entry in entries) {
        NSString *name = entry[@"name"];
        if (![name isKindOfClass:NSString.class] || ![name hasPrefix:kSDCMaterialPrefix]) continue;
        [folders addObject:entry];
    }
    [folders sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSInteger am = [a[@"mtime"] integerValue], bm = [b[@"mtime"] integerValue];
        if (am != bm) return am > bm ? NSOrderedAscending : NSOrderedDescending;
        return [a[@"name"] compare:b[@"name"]];
    }];
    NSUInteger start = (mode == SystemDataCleanupModeApply && folders.count > 0) ? 1 : 0;
    NSUInteger removed = 0;
    for (NSUInteger i = start; i < folders.count; i++) {
        NSString *path = [tmp stringByAppendingPathComponent:folders[i][@"name"]];
        NSUInteger n = 0;
        NSString *delErr = nil;
        if (settings_root_delete_tree(path, tmp, 4000, &n, &delErr)) {
            removed++;
            stats->removed += n ? n : 1;
        } else if (n > 0) {
            stats->removed += n;
            stats->failures++;
        } else {
            stats->failures++;
            sdc_log("[SYSData] Could not remove %s: %s\n", path.UTF8String,
                    (delErr ?: @"unknown").UTF8String);
        }
    }
    stats->materials += removed;
    sdc_log("[SYSData] SpringBoard materials: %lu folder(s)%s, removed %lu.\n",
            (unsigned long)folders.count, incomplete ? " (list incomplete)" : "",
            (unsigned long)removed);
}

static BOOL sdc_root_cleanup(SystemDataCleanupMode mode, SDCStats *stats)
{
    // Probe the warm launchd root channel first.
    BOOL incomplete = NO;
    NSString *err = nil;
    NSArray<NSDictionary *> *probe =
        settings_root_list_directory(@"/private/var/mobile", &incomplete, &err);
    if (!probe) return NO;

    sdc_root_cleanup_springboard_materials(mode, stats);

    for (NSString *root in sdc_crash_roots()) {
        BOOL inc = NO;
        NSString *listErr = nil;
        NSArray<NSDictionary *> *entries =
            settings_root_list_directory(root, &inc, &listErr);
        if (!entries) continue;
        for (NSDictionary *entry in entries) {
            NSString *name = entry[@"name"];
            if (![name isKindOfClass:NSString.class] || !name.length) continue;
            NSString *path = [root stringByAppendingPathComponent:name];
            NSUInteger n = 0;
            NSString *delErr = nil;
            if (settings_root_delete_tree(path, root, 4000, &n, &delErr)) {
                stats->removed += n ? n : 1;
            } else if (n > 0) {
                stats->removed += n;
                stats->failures++;
            } else {
                stats->failures++;
            }
        }
    }

    // Stale temp files in the exact folders Cyanide's system-file tools write.
    BOOL inc = NO;
    NSString *callErr = nil;
    NSArray<NSDictionary *> *callEntries =
        settings_root_list_directory(kSDCCallServicesDir, &inc, &callErr);
    for (NSDictionary *entry in callEntries) {
        NSString *name = entry[@"name"];
        if (![name isKindOfClass:NSString.class] || ![name hasSuffix:@".cyanide.tmp"]) continue;
        sdc_root_delete_exact(kSDCCallServicesDir, name, stats);
    }

    BOOL cacheInc = NO;
    NSString *cacheErr = nil;
    NSArray<NSDictionary *> *cacheEntries =
        settings_root_list_directory(kSDCTelephonyCacheRoot, &cacheInc, &cacheErr);
    for (NSDictionary *entry in cacheEntries) {
        NSString *name = entry[@"name"];
        if (![name isKindOfClass:NSString.class] || ![name hasPrefix:@"TelephonyUI-"] ||
            ![entry[@"isDirectory"] boolValue]) continue;
        NSString *dir = [kSDCTelephonyCacheRoot stringByAppendingPathComponent:name];
        BOOL inc2 = NO;
        NSString *err2 = nil;
        NSArray<NSDictionary *> *children = settings_root_list_directory(dir, &inc2, &err2);
        for (NSDictionary *child in children) {
            NSString *cname = child[@"name"];
            if (![cname isKindOfClass:NSString.class] || ![cname hasSuffix:@".cyanide.tmp"]) continue;
            sdc_root_delete_exact(dir, cname, stats);
        }
    }

    sdc_root_delete_exact(kSDCLaunchdDir, @"disabled.plist.cyanide.tmp", stats);
    sdc_root_delete_exact(kSDCConfigurationProfilesDir,
                          @"CloudConfigurationDetails.plist.cyanide.tmp", stats);

    if (mode == SystemDataCleanupModeFactoryReset || !remote_call_uses_vphone_bridge()) {
        NSString *cacheParent = @"/private/var/mobile/Library/Caches";
        if (sdc_path_strictly_inside(kSDCSocketPath, cacheParent)) {
            NSString *sockErr = nil;
            if (settings_root_delete_file(kSDCSocketPath, cacheParent, &sockErr))
                stats->removed++;
            else if (![sockErr containsString:@"No such file"])
                stats->failures++;
        }
    }
    return YES;
}

#pragma mark - Fallback routes

static BOOL sdc_target_list_contains(NSArray<NSString *> *targets, NSString *path)
{
    return [targets containsObject:path];
}

static BOOL sdc_try_worse_query(SystemDataCleanupMode mode, SDCStats *stats)
{
    NSString *bundle = NSBundle.mainBundle.bundleIdentifier ?: @"com.revealer.terminus";
    NSString *group = [@"group." stringByAppendingString:bundle];
    BOOL altFlags = NSProcessInfo.processInfo.operatingSystemVersion.majorVersion < 27;
    NSMutableArray<NSString *> *targets = [NSMutableArray array];
    NSString *sb = sdc_find_springboard_mcm();
    if (sb.length) [targets addObject:[sb stringByAppendingPathComponent:@"tmp"]];
    [targets addObject:kSDCContainerParent];
    [targets addObject:@"/private/var/mobile/Library/Caches"];
    [targets addObjectsFromArray:sdc_crash_roots()];
    if (!sdc_target_list_contains(targets, kSDCCallServicesDir))
        [targets addObject:kSDCCallServicesDir];
    [targets addObject:kSDCLaunchdDir];
    [targets addObject:kSDCConfigurationProfilesDir];

    NSMutableArray<NSNumber *> *handles = [NSMutableArray array];
    int lastCode = 0;
    for (NSString *target in targets) {
        int64_t h = atria_worse_query(target.fileSystemRepresentation, group.UTF8String,
                                      altFlags, false);
        lastCode = (int)h;
        if (h >= 0) [handles addObject:@(h)];
    }
    sdc_log("[SYSData] worse_query: %lu handle(s), last result %d (group %s).\n",
            (unsigned long)handles.count, lastCode, group.UTF8String);
    if (!handles.count) return NO;
    // Give local cleanup every granted target, then release our handles.
    sdc_local_cleanup(mode, stats);
    for (NSNumber *h in handles) atria_worse_query_release(h.longLongValue);
    return YES;
}

static NSDictionary *sdc_hotd0g_dict(NSString *what, NSDictionary *r)
{
    id err = r[@"error"] ?: r[@"detail"] ?: @"";
    sdc_log("[SYSData] hotd0g %s: ok=%d %s\n", what.UTF8String,
            [r[@"ok"] boolValue], [err isKindOfClass:NSString.class] ? [err UTF8String] : "");
    return r;
}

static BOOL sdc_try_hotd0g(SystemDataCleanupMode mode, SDCStats *stats)
{
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    NSDictionary *conn = hd_connect();
    if (![conn[@"ok"] boolValue]) {
        sdc_log("[SYSData] hotd0g connect failed: %s\n",
                [conn[@"error"] isKindOfClass:NSString.class] ? [conn[@"error"] UTF8String] : "unknown");
        return NO;
    }
    BOOL granted = NO;
    NSDictionary *photos = sdc_hotd0g_dict(@"photos containers", hd_photos_grant(kSDCContainerParent));
    if ([photos[@"ok"] boolValue]) granted = YES;

    // Keep the LocalStorage inode sweep bounded; the fallback walker can still
    // find an inode from an ancestor when the sweep misses the leaf.
    hd_inode_sweep(400000, 4.0);
    if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start < 14ull * NSEC_PER_SEC) {
        NSDictionary *lib = sdc_hotd0g_dict(@"fid Library", hd_fid_grant(@"/private/var/mobile/Library"));
        if ([lib[@"ok"] boolValue]) granted = YES;
    }
    if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start < 16ull * NSEC_PER_SEC) {
        NSDictionary *logs = sdc_hotd0g_dict(@"fid var/logs CrashReporter",
                                             hd_fid_grant(@"/private/var/logs/CrashReporter"));
        if ([logs[@"ok"] boolValue]) granted = YES;
    }
    if (!granted) return NO;
    sdc_local_cleanup(mode, stats);
    return YES;
}

#pragma mark - Apply completion observer

// Every Apply Tweaks / queued package commit ends by posting this notification
// (from settings_run_actions_internal or PackageQueue's no-run finish). Observe
// it once here so each apply triggers the background cleanup, coalesced if two
// completions land close together.
__attribute__((constructor)) static void sdc_install_apply_observer(void)
{
    @autoreleasepool {
        static id token = nil;
        token = [NSNotificationCenter.defaultCenter
            addObserverForName:@"SettingsActionsDidCompleteNotification"
                        object:nil
                         queue:NSOperationQueue.mainQueue
                    usingBlock:^(NSNotification *note) {
                        (void)note;
                        system_data_cleanup_schedule_apply();
                    }];
    }
}

#pragma mark - Public entry points

void system_data_cleanup_begin_factory_reset(void)
{
    __sync_lock_test_and_set(&gSDCFactoryReset, 1);
}

static void sdc_run_ladder(SystemDataCleanupMode mode, SDCStats *stats,
                           NSString **routeOut, NSString **detailOut)
{
    *stats = (SDCStats){0};
    *routeOut = @"none";
    NSString *detail = @"";

    // 1. Terminus / KRW: launchd is root and unsandboxed and can unlink
    //    anything in the allowlisted roots without new exploits.
    if (kexploit_krw_ready()) {
        SDCStats rs = {0};
        if (sdc_root_cleanup(mode, &rs)) {
            *stats = rs;
            *routeOut = @"launchd-root";
            *detailOut = @"deleted through Terminus launchd root session";
            return;
        }
        detail = @"launchd root session unavailable";
    }

    // 2. A full "/" sandbox extension issued earlier (File Browser /
    //    Factory Reset) lets this process delete the same roots directly.
    if (settings_filesystem_access_available()) {
        SDCStats ls = {0};
        sdc_local_cleanup(mode, &ls);
        *stats = ls;
        *routeOut = @"filesystem";
        *detailOut = @"deleted with active full filesystem extension";
        return;
    }

    // 3. Ask SpringBoard (through Terminus RemoteCall) for the "/" rw
    //    extension, same as File Browser's unlock. Never starts a fresh
    //    exploit run.
    {
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block BOOL unlocked = NO;
        settings_unlock_filesystem_async(NO, ^(BOOL ok, NSString *msg) {
            (void)msg;
            unlocked = ok;
            dispatch_semaphore_signal(sem);
        });
        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
                                                       (int64_t)(12 * NSEC_PER_SEC))) == 0 &&
            unlocked && settings_filesystem_access_available()) {
            SDCStats ls = {0};
            sdc_local_cleanup(mode, &ls);
            *stats = ls;
            *routeOut = @"springboard-extension";
            *detailOut = @"deleted with SpringBoard-issued full filesystem extension";
            return;
        }
        detail = @"SpringBoard extension unavailable";
    }

    // 4. worse_query (needs an App Group container; a plain unsigned IPA
    //    usually has no App Group entitlement, so this can return -1).
    {
        SDCStats ws = {0};
        if (sdc_try_worse_query(mode, &ws)) {
            *stats = ws;
            *routeOut = @"worse_query";
            *detailOut = @"deleted through worse_query sandbox extension";
            return;
        }
    }

    // 5. hotd0g: VoiceShortcuts/FileProvider bookmark grants for the
    //    Containers and Library trees, then local deletion.
    {
        SDCStats hs = {0};
        if (sdc_try_hotd0g(mode, &hs)) {
            *stats = hs;
            *routeOut = @"hotd0g";
            *detailOut = @"deleted through hotd0g sandbox grants";
            return;
        }
        detail = @"no sandbox access route available";
    }
    *detailOut = detail;
}

NSDictionary<NSString *, id> *system_data_cleanup_run(SystemDataCleanupMode mode)
{
    static NSLock *runLock;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ runLock = [NSLock new]; });
    [runLock lock];
    @try {
        SDCStats stats = {0};
        NSString *route = @"none";
        NSString *detail = @"";
        sdc_run_ladder(mode, &stats, &route, &detail);
        NSMutableDictionary *summary = [NSMutableDictionary dictionary];
        summary[@"route"] = route;
        summary[@"detail"] = detail ?: @"";
        summary[@"removed"] = @(stats.removed);
        summary[@"materials"] = @(stats.materials);
        summary[@"bytes"] = @(stats.bytes);
        summary[@"failures"] = @(stats.failures);
        sdc_log("[SYSData] cleanup done (%s): route=%s removed=%lu materials=%lu failures=%lu bytes=%llu\n",
                mode == SystemDataCleanupModeFactoryReset ? "factory-reset" : "apply",
                route.UTF8String, (unsigned long)stats.removed,
                (unsigned long)stats.materials, (unsigned long)stats.failures, stats.bytes);
        if (stats.failures > 0)
            sdc_log("[SYSData] some items could not be removed; see log above.\n");
        return [summary copy];
    } @finally {
        [runLock unlock];
    }
}

void system_data_cleanup_schedule_apply(void)
{
    if (__atomic_load_n(&gSDCFactoryReset, __ATOMIC_ACQUIRE)) return;
    if (!__sync_bool_compare_and_swap(&gSDCScheduled, 0, 1)) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        // Give the apply completion UI a beat to settle before touching
        // launchd again.
        usleep(150 * 1000);
        if (!__atomic_load_n(&gSDCFactoryReset, __ATOMIC_ACQUIRE)) {
            (void)system_data_cleanup_run(SystemDataCleanupModeApply);
        }
        __sync_lock_release(&gSDCScheduled);
    });
}
