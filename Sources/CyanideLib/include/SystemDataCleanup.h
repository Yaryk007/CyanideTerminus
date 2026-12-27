//
//  SystemDataCleanup.h
//  Cyanide
//
//  Clears Cyanide/Terminus leftovers that iOS counts under Settings →
//  iPhone Storage → System Data: stale SpringBoard material recipe folders,
//  crash reports and leftover temp files. Runs after every apply and as part
//  of Factory Reset.
//

#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, SystemDataCleanupMode) {
    SystemDataCleanupModeApply = 0,         // keep the newest material folder
    SystemDataCleanupModeFactoryReset = 1,  // remove every Cyanide leftover
};

// Blocking; call off the main thread. Returns a summary dictionary.
NSDictionary<NSString *, id> *system_data_cleanup_run(SystemDataCleanupMode mode);

// Fire-and-forget background cleanup after an apply completes. Coalesces
// repeated requests; never blocks the caller.
void system_data_cleanup_schedule_apply(void);

// Stops a queued apply cleanup from starting while Factory Reset is running.
void system_data_cleanup_begin_factory_reset(void);
