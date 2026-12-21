// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) {
            return 2;
        }
        NSString *command = [NSString stringWithUTF8String:argv[1]];
        LAContext *context = [[LAContext alloc] init];
        if ([command isEqualToString:@"check"]) {
            BOOL available = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                                                   error:NULL];
            puts(available ? "available" : "unavailable");
            return 0;
        }
        if (![command isEqualToString:@"verify"]) {
            return 2;
        }
        const char *rawReason = getenv("COYOTE_BIO_REASON");
        NSString *reason = rawReason
            ? [NSString stringWithUTF8String:rawReason]
            : @"unlock your vault";
        if (reason == nil || reason.length == 0) {
            reason = @"unlock your vault";
        }
        context.localizedFallbackTitle = @"";
        if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:NULL]) {
            puts("denied");
            return 1;
        }
        dispatch_semaphore_t completed = dispatch_semaphore_create(0);
        __block BOOL accepted = NO;
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                localizedReason:reason
                          reply:^(BOOL success, NSError *error) {
            accepted = success;
            dispatch_semaphore_signal(completed);
        }];
        long timedOut = dispatch_semaphore_wait(
            completed,
            dispatch_time(DISPATCH_TIME_NOW, 60LL * (long long)NSEC_PER_SEC)
        );
        if (timedOut == 0 && accepted) {
            puts("ok");
            return 0;
        }
        puts("denied");
        return 1;
    }
}
