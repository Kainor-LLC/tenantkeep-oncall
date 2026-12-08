// Registers the Swift class TKManagedConfigurationReset (ManagedConfigurationReset.swift) as
// an observer of the whole test bundle as soon as the bundle is loaded, before XCTest starts
// it. A test bundle's principal class would do the same, but that needs a project change;
// files in this folder are compiled without one.

#import <Foundation/Foundation.h>
#import <XCTest/XCTest.h>

@interface TKManagedConfigurationResetLoader : NSObject
@end

@implementation TKManagedConfigurationResetLoader

+ (void)load {
    Class observerClass = NSClassFromString(@"TKManagedConfigurationReset");
    if (observerClass == Nil) { return; }
    id<XCTestObservation> observer = [[observerClass alloc] init];
    [[XCTestObservationCenter sharedTestObservationCenter] addTestObserver:observer];
}

@end
