#import <Foundation/Foundation.h>
#include <stdbool.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN

/// Requests a sandbox extension for one supported container path.
/// The caller owns the returned handle and must release it.
int64_t atria_worse_query(const char *target, const char *group, bool alternateFlags, bool createDirectory);
void atria_worse_query_release(int64_t handle);

NS_ASSUME_NONNULL_END
