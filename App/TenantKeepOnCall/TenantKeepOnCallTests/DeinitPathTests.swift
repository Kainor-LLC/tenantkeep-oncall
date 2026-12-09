import XCTest
import SwiftUI
import AuthKit
import InventoryKit
import CredentialKit
import ConditionalAccessKit
import TenantPulseKit
import ThreatDigestKit
import ApprovalsKit
import SecurityKit
import DeviceActionsKit
import UserActionsKit
import GroupWritesKit
import SignInTriageKit
import NotificationsKit
import SavedSearchKit
import RelayKit
import PlatformSecurity
@testable import TenantKeepOnCall

// How an object of the app is released. A target isolated to the main actor by default gives
// a class with no deinit written one that the compiler runs on the main actor, through
// `swift_task_deinitOnExecutor`. On the main thread, outside a task, with a task-local value
// bound, iOS 18.6's runtime takes a marker from its no-task stack allocator and hands it to
// `free`, which aborts ("pointer being freed was not allocated"). iOS 27.2's takes it from
// `malloc`. Two kinds of test:
//
// - The releases: the ones that end on the main thread outside a task abort on iOS 18.6 for a
//   class with that deinit. All of them pass on any other.
//
//     APP_TEST_DESTINATION='platform=iOS Simulator,id=<an iOS 18.6 simulator>' ./scripts/app-test-check.sh
//
// - The symbols of the built binaries, which catch the next such class on any simulator. The
//   Mac app's are read by app-test-check.sh.

@MainActor
final class DeinitPathTests: XCTestCase {
    private enum Bound { @TaskLocal static var value = 0 }

    /// Hands one object to another thread. Unchecked because the object is not Sendable: the
    /// main thread builds it and never touches it again, and the other thread only lets go
    /// of it, after `Thread.start` or `Task.detached` has put the two in order.
    private final class Handover: @unchecked Sendable {
        private var object: AnyObject?
        init(_ object: AnyObject) { self.object = object }
        func letGo() { object = nil }
    }

    private struct Made {
        let name: String
        let make: @MainActor () -> AnyObject
        init(_ name: String, _ make: @escaping @MainActor () -> AnyObject) { self.name = name; self.make = make }
    }

    private nonisolated static let rounds = 50

    private let device = DemoInventoryProvider.fleet[0]
    private let deviceTarget = DeviceActionTarget(managedDeviceId: "md-1", deviceName: "LT-FIELD-207", platform: .windows,
                                                  ownerType: "company", hasEntraIdentity: true)

    /// `SignInAgain`, some of the classes that hold one, and other classes a test can build.
    /// Not here: these holders of a `SignInAgain`, which have a deinit written of their own, so
    /// the compiler gives them none on the main actor (`SecurityListModel`,
    /// `PeopleDirectoryModel`, `SignInTriageModel`, `PersonGroupsModel`, `GroupDirectoryModel`,
    /// `GroupPageModel`, `AddMembersModel`, `AddDevicesModel`); the ones that are private; and
    /// the ones that live as long as the process (`AppSettings`, `AppProtection`,
    /// `ManagedConfigStore`, `WatchConnector`). The symbol test covers them all.
    private func everyClass() -> [Made] {
        let policy = DemoConditionalAccessProvider.policies(now: Date())[0]
        let device = device, deviceTarget = deviceTarget
        let person = UserActionTarget(userId: "u-jane", userPrincipalName: "jane.okafor@demo.example", displayName: "Jane Okafor")
        let defaults = UserDefaults(suiteName: "TenantKeepOnCallTests.deinitPath")!
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: "TenantKeepOnCallTests.deinitPath") }
        return [
            Made("SignInAgain") { SignInAgain() },
            Made("DeviceListModel") { DeviceListModel(inventory: DemoInventoryProvider(latency: .zero)) },
            Made("ConditionalAccessListModel") { ConditionalAccessListModel(provider: DemoConditionalAccessProvider(latency: .zero)) },
            Made("ConditionalAccessDetailModel") { ConditionalAccessDetailModel(policy: policy, provider: DemoConditionalAccessProvider(latency: .zero)) },
            Made("TenantPulseModel") { TenantPulseModel(provider: DemoTenantPulseProvider(latency: .zero)) },
            Made("ThreatDigestModel") { ThreatDigestModel(provider: DemoThreatDigestProvider(latency: .zero)) },
            Made("ApprovalsModel") { ApprovalsModel(provider: DemoApprovalsProvider(latency: .zero)) },
            Made("ActivateFormState") { ActivateFormState() },
            Made("DeviceActionsModel") { DeviceActionsModel(target: deviceTarget, provider: DemoDeviceActionsProvider()) },
            Made("UserActionsModel") {
                UserActionsModel(target: person, provider: DemoUserActionsProvider(), tapIssuer: DemoTemporaryAccessPassService())
            },
            Made("DeviceDetailModel") {
                DeviceDetailModel(device: device, provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                  bitLocker: DemoBitLockerService(), isDemo: true)
            },
            Made("EmailHuntModel") {
                EmailHuntModel(hunt: .fromSender, provider: DemoEmailHuntingProvider(), requestConsent: nil)
            },
            Made("CrossTenantSearchModel") {
                CrossTenantSearchModel(search: SavedSearch(name: "Laptops", scope: .devices, query: "LAP"),
                                       targets: [CrossTenantTarget(tenantId: "t-1", label: "Contoso")],
                                       sources: { _ in throw AuthError.noAccount })
            },
            Made("NotificationsSettingsModel") {
                NotificationsSettingsModel(tenants: [], store: InMemoryNotificationPreferencesStore())
            },
            Made("SavedSearchLibrary") { SavedSearchLibrary(store: MemorySavedSearchStore([])) },
            Made("RelayCoordinator") {
                RelayCoordinator(RelayDependencies(
                    phone: RelayPhone(store: MemoryRelayStateStore(nil)), defaults: defaults,
                    preferences: InMemoryNotificationPreferencesStore(),
                    send: { _ in throw AuthError.noAccount }, push: { _ in }, reminder: { _ in }))
            },
            Made("AppRootModel") { AppRootModel(sessionEnds: SessionEndRecord(defaults: defaults), ledger: SharedSessionLedger()) },
            Made("SessionAuth") { SessionAuth() },
            Made("OneAtATime") { OneAtATime() },
            Made("AppLockModel") { AppLockModel() },
            Made("AppLockPresenter") { AppLockPresenter() },
            Made("ReaderView") { WindowSceneReader.ReaderView(window: { _ in }, found: { _ in }) },
            Made("HingeMonitor.Coordinator") { HingeMonitor.Coordinator(binding: .constant(.closed)) },
            Made("TourWindows") { TourWindows() },
            Made("AlertsNotificationDelegate") { AlertsNotificationDelegate() },
            Made("AppNotificationDelegate") { AppNotificationDelegate() },
            Made("FeedbackThreadPresenter") { FeedbackThreadPresenter() },
            Made("FeedbackPush") {
                FeedbackPush(store: InMemoryFeedbackStore(), route: { .emailOnly(.notInThisBuild) },
                             makeSender: { FeedbackSender(base: $0, store: InMemoryFeedbackStore()) }, environment: "sandbox",
                             notificationStatus: { .denied }, askToNotify: { false }, register: {})
            },
            Made("AppDelegate") { AppDelegate() },
            Made("WatchHandlers.Memory") { WatchHandlers.Memory() },
            Made("WatchHandlers.GlanceFailures") { WatchHandlers.GlanceFailures() },
        ]
    }

    // MARK: - the releases

    /// The main thread, outside a task, a task-local value bound: the one that aborted.
    func testReleasedOnTheMainThreadOutsideATask() {
        let made = everyClass()
        var releases = 0
        for item in made {
            for round in 0..<Self.rounds {
                XCTAssertNil(withUnsafeCurrentTask { $0 == nil ? nil : true }, "the test must not run in a task")
                weak var gone: AnyObject?
                Bound.$value.withValue(round + 1) {
                    autoreleasepool {
                        let object = item.make()
                        gone = object
                    }
                }
                XCTAssertNil(gone, "\(item.name) was not released, so this shows nothing about its deinit")
                if gone != nil { break }
                releases += 1
            }
        }
        XCTAssertEqual(releases, made.count * Self.rounds)
    }

    /// From a block the main queue runs while XCTest waits. XCTest has a value of its own bound
    /// then, which is how the first reports of this came about.
    func testReleasedOnTheMainThreadFromTheRunLoop() {
        let made = everyClass()
        for item in made {
            let ran = expectation(description: item.name)
            ran.expectedFulfillmentCount = Self.rounds
            for _ in 0..<Self.rounds {
                DispatchQueue.main.async {
                    weak var gone: AnyObject?
                    autoreleasepool {
                        let object = item.make()
                        gone = object
                    }
                    XCTAssertNil(gone, item.name)
                    ran.fulfill()
                }
            }
            wait(for: [ran], timeout: 60)
        }
    }

    func testReleasedInATaskOnTheMainActor() async {
        let made = everyClass()
        for item in made {
            for round in 0..<Self.rounds {
                weak var gone: AnyObject?
                await Bound.$value.withValue(round + 1) {
                    await Task { @MainActor in
                        autoreleasepool {
                            let object = item.make()
                            gone = object
                        }
                    }.value
                }
                XCTAssertNil(gone, item.name)
            }
        }
    }

    /// Off the main thread, in a detached task. The deinit the compiler gives is queued for
    /// the main thread then, and aborts there when what it releases has another.
    func testReleasedOffTheMainThreadInATask() async {
        let made = everyClass()
        for item in made {
            for round in 0..<Self.rounds {
                let handover = Handover(item.make())
                await Task.detached {
                    Bound.$value.withValue(round + 1) { autoreleasepool { handover.letGo() } }
                }.value
            }
        }
        await drainMain()
    }

    /// Off the main thread, outside a task, a task-local value bound.
    func testReleasedOffTheMainThreadOutsideATask() async {
        let made = everyClass()
        for item in made {
            for round in 0..<Self.rounds {
                let handover = Handover(item.make())
                await withCheckedContinuation { done in
                    Thread {
                        precondition(!Thread.isMainThread)
                        Bound.$value.withValue(round + 1) { autoreleasepool { handover.letGo() } }
                        done.resume()
                    }.start()
                }
            }
        }
        await drainMain()
    }

    /// A lock window is up, and its presenter goes on another thread: UIKit still takes the
    /// window away on the main thread.
    func testALockPresenterReleasedOffTheMainThreadReleasesItsWindow() async throws {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let before = Set(scene.windows.map(ObjectIdentifier.init))
        weak var window: UIWindow?
        let handover: Handover = autoreleasepool {
            let presenter = AppLockPresenter()
            presenter.attach(to: scene, model: AppLockModel())
            presenter.setLocked(true)
            window = scene.windows.first { !before.contains(ObjectIdentifier($0)) }
            return Handover(presenter)
        }
        XCTAssertNotNil(window)
        // Out of the scene first, as unlocking does: a visible window is held by its scene.
        window?.isHidden = true
        await Task.detached { autoreleasepool { handover.letGo() } }.value
        await waitFor(within: .seconds(1), every: .milliseconds(20)) { window == nil }
        XCTAssertNil(window)
        scene.windows.filter { $0.windowLevel == .normal }.forEach { $0.accessibilityElementsHidden = false }
        scene.windows.first { $0.windowLevel == .normal && !$0.isHidden }?.makeKey()
    }

    /// What an object held goes with it, on the thread that let go of it: nothing waits for
    /// the main thread, which is held here while the other thread lets go.
    func testWhatAnObjectHeldIsReleasedOnTheThreadThatLetGoOfIt() {
        final class Held: Sendable {}
        for _ in 0..<Self.rounds {
            weak var held: Held?
            let handover: Handover = autoreleasepool {
                let object = Held()
                held = object
                return Handover(ApprovalsModel(provider: DemoApprovalsProvider(latency: .zero),
                                               authenticate: { _ in withExtendedLifetime(object) { .authenticated } }))
            }
            XCTAssertNotNil(held)
            let done = DispatchSemaphore(value: 0)
            Thread {
                autoreleasepool { handover.letGo() }
                done.signal()
            }.start()
            done.wait()
            XCTAssertNil(held)
        }
    }

    private func drainMain() async {
        await withCheckedContinuation { done in DispatchQueue.main.async { done.resume() } }
    }

    // MARK: - the binaries

    /// No class in the app, the notification extension, the watch app or its complications
    /// has a deinit the compiler runs on the main actor. Read from what was built: whether a
    /// class gets one follows from the target's settings, not from its own text.
    func testNoClassInTheBuiltAppHasADeinitRunOnTheMainActor() throws {
        var names: [String: [String]] = [:]
        let root = Bundle.main.bundleURL.resolvingSymlinksInPath()
        let files = try XCTUnwrap(FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey]))
        for case let file as URL in files {
            let path = String(file.resolvingSymlinksInPath().path.dropFirst(root.path.count + 1))
            // Microsoft's frameworks and Apple's test support, which this repository does not
            // build, and the tests.
            if path.split(separator: "/").contains(where: { $0 == "Frameworks" || $0.hasSuffix(".xctest") }) { continue }
            guard try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { continue }
            if let symbols = try Self.symbols(of: file) { names[path] = symbols }
        }
        // Each binary was found, and has its names: a stripped one would pass whatever it held.
        // "fD" ends the name of a deallocating deinit of any kind; the other two have no class
        // of their own with one.
        for (binary, start, end) in [("TenantKeepOnCall.debug.dylib", "_$s16TenantKeepOnCall11SignInAgainC", "fD"),
                                     ("OnCallWatch Watch App.debug.dylib", "_$s012OnCallWatch_C4_App0C5ModelC", "fD"),
                                     ("RelayNotificationService.debug.dylib", "_$s24RelayNotificationService", ""),
                                     ("OnCallComplicationsExtension.debug.dylib", "_$s28OnCallComplicationsExtension", "")] {
            let found = names.filter { $0.key.hasSuffix("/" + binary) || $0.key == binary }.flatMap(\.value)
            XCTAssertTrue(found.contains { $0.hasPrefix(start) && (end.isEmpty || $0.hasSuffix(end)) },
                          "\(binary) is not there or has no names: \(names.keys.sorted())")
        }
        for (path, symbols) in names {
            // "fZ" ends the name of an isolated deallocating deinit. ResourceBundleClass is
            // Xcode's own, in the generated asset symbols, and nothing ever makes one.
            let isolated = symbols.filter { $0.hasPrefix("_$s") && $0.hasSuffix("fZ") && !$0.contains("ResourceBundleClass") }
            XCTAssertEqual(isolated, [], "\(path): write `nonisolated deinit {}` in these classes (see SignInAgain)")
        }
    }

    /// The names in a Mach-O file's symbol table, or nil for any other file.
    private static func symbols(of file: URL) throws -> [String]? {
        let data = try Data(contentsOf: file, options: .mappedIfSafe)
        func word(_ at: Int) -> Int { Int(data[at]) | Int(data[at + 1]) << 8 | Int(data[at + 2]) << 16 | Int(data[at + 3]) << 24 }
        func bigWord(_ at: Int) -> Int { Int(data[at]) << 24 | Int(data[at + 1]) << 16 | Int(data[at + 2]) << 8 | Int(data[at + 3]) }
        guard data.count >= 32 else { return nil }
        var slices: [Int] = []
        if word(0) == 0xFEED_FACF {
            slices = [0]
        } else if bigWord(0) == 0xCAFE_BABE {
            slices = (0..<bigWord(4)).map { bigWord(8 + $0 * 20 + 8) }
        } else {
            return nil
        }
        var names: [String] = []
        for slice in slices {
            XCTAssertEqual(word(slice), 0xFEED_FACF, "a slice of \(file.lastPathComponent) is not 64-bit")
            var command = slice + 32
            for _ in 0..<word(slice + 16) {
                if word(command) == 2 {  // LC_SYMTAB
                    let (symbols, count, strings) = (slice + word(command + 8), word(command + 12), slice + word(command + 16))
                    for index in 0..<count where data[symbols + index * 16 + 4] & 0xE0 == 0 {  // not a debugging entry
                        let start = strings + word(symbols + index * 16)
                        var end = start
                        while data[end] != 0 { end += 1 }
                        names.append(String(decoding: data[start..<end], as: UTF8.self))
                    }
                }
                command += word(command + 4)
            }
        }
        return names
    }
}
