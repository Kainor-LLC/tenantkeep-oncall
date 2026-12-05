import XCTest
import Foundation

/// The Graph change watch (phase 3 step J) only watches what scripts/graph-watch/manifest.json
/// lists. This keeps that list honest: every Graph path written in shipped code must be
/// covered by a manifest entry, so a new call cannot ship unwatched. Shipped code is the
/// Kits' sources, the app targets' sources (the iPhone app, the Mac menu bar app, the watch,
/// its complications and the notification extension), and the Instant alerts watcher
/// (watch/function), whose reads must be covered by an entry whose kit is "Watcher" so the
/// change watch's report names the watcher as the one affected.
///
/// It lives here, not in scripts/graph-watch/test_graph_watch.py, because this test runs in
/// the gates before every commit, while the Python self-test runs only in the daily workflow,
/// after the code is already on main.
final class GraphManifestTests: XCTestCase {

    /// The scan does not keep a list of Graph's top-level names: every string literal that
    /// starts with "/" and a name (or with Graph's full address and a version) is taken to be
    /// a Graph path. These are the ones in shipped code that are not a Graph request, each
    /// with its reason, as "file: literal". A new one fails the test until it is listed here
    /// or in the manifest, and an entry here that the scan no longer finds fails it too.
    private static let notGraph: [String: String] = [
        "DigestParsers.swift: /sug/v2.0/en-US/vulnerability":
            "the MSRC address on api.msrc.microsoft.com, watched as the feed digest.msrc",
        "Approvals.swift: /demo":
            "the stage path the demo approval passes; the demo makes no request",
        "GroupWrites.swift: /v1.0/directoryObjects/":
            "the @odata.id in the body of the members/$ref write, an address Graph reads, not one the app requests",
        "EmailHunting.swift: /reset":
            "the end of a made-up web address in the demo tenant's click rows",
        "WatchOptions.cs: /service":
            "the end of the relay's address, which is not Graph"
    ]

    /// The kit that names the Instant alerts watcher in the manifest.
    private static let watcherKit = "Watcher"

    private var packageRoot: URL {
        // Tests/AuthKitTests/this file -> TenantKeepKit
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    private var repositoryRoot: URL { packageRoot.deletingLastPathComponent() }

    /// Placeholders and interpolations become one token; the API version prefix goes.
    private func normalize(_ path: String) -> String {
        var p = path
        for version in ["/v1.0/", "/beta/"] where p.hasPrefix(version) { p = "/" + p.dropFirst(version.count) }
        if let q = p.firstIndex(of: "?") { p = String(p[..<q]) }
        p = p.replacingOccurrences(of: #"\{[^}]*\}"#, with: "{x}", options: .regularExpression)
        p = p.replacingOccurrences(of: #"\\\([^)]*\)"#, with: "{x}", options: .regularExpression)
        p = p.replacingOccurrences(of: #"\([^)]*\)"#, with: "", options: .regularExpression)
        return p
    }

    private func manifestCalls() throws -> [[String: Any]] {
        let url = repositoryRoot.appendingPathComponent("scripts/graph-watch/manifest.json")
        let json = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        return try XCTUnwrap(json?["calls"] as? [[String: Any]])
    }

    private func manifestPaths(kit: String? = nil) throws -> [String] {
        try manifestCalls()
            .filter { kit == nil || ($0["kit"] as? String) == kit }
            .compactMap { $0["path"] as? String }
            .map(normalize)
    }

    /// The Graph paths written in one file's text. A path is a string literal that starts with
    /// "/" and a name, whatever the name is, or with `https://graph.microsoft.com/` and a
    /// version and a name (that one is kept from the version on). A path literal followed by
    /// `+ expression + "literal"` or `+ "literal"` is joined to it, the expression becoming a
    /// placeholder, until the path reaches its query; the `+` may start the next line, so
    /// `"/users/" + Uri.EscapeDataString(id)` on one line and `+ "/joinedTeams"` on the next is
    /// one path. A literal joined that way is not counted again on its own. The expression
    /// between two literals must sit on one line and hold no quote, `+`, comma, semicolon or
    /// brace; a path built any other way is seen only up to that point.
    private func paths(in text: String) throws -> [String] {
        let regex = try NSRegularExpression(pattern:
            "\"(?:https://graph\\.microsoft\\.com(?=/(?:v1\\.0|beta)/))?(/(?:v1\\.0/|beta/)?[A-Za-z][A-Za-z0-9_]*(?:[/?(][^\"\\n]*)?)\"")
        let literal = try NSRegularExpression(pattern: "\\s*\\+\\s*\\$?\"([^\"\\n]*)\"")
        let expressionThenLiteral = try NSRegularExpression(pattern: "[ \\t]*\\+[ \\t]*[^\"+;,{}\\n]+?\\s*\\+\\s*\\$?\"([^\"\\n]*)\"")
        // Comment lines go, keeping the line breaks.
        let code = text.components(separatedBy: "\n").map { line -> String in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            return trimmed.hasPrefix("//") || trimmed.hasPrefix("*") || trimmed.hasPrefix("/*") ? "" : line
        }.joined(separator: "\n")
        let ns = code as NSString
        var found: [String] = []
        var consumed = 0
        for match in regex.matches(in: code, range: NSRange(location: 0, length: ns.length)) {
            if match.range.location < consumed { continue }
            var path = ns.substring(with: match.range(at: 1))
            var position = match.range.location + match.range.length
            while !path.contains("?") {
                let rest = NSRange(location: position, length: ns.length - position)
                if let next = literal.firstMatch(in: code, options: .anchored, range: rest) {
                    path += ns.substring(with: next.range(at: 1))
                    position = next.range.location + next.range.length
                } else if let next = expressionThenLiteral.firstMatch(in: code, options: .anchored, range: rest) {
                    path += "{x}" + ns.substring(with: next.range(at: 1))
                    position = next.range.location + next.range.length
                } else {
                    break
                }
            }
            consumed = position
            // A literal that is only a version ("/beta/") names no resource.
            let bare = normalize(path).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if bare.isEmpty || bare == "beta" || bare == "v1.0" { continue }
            found.append(path)
        }
        return found
    }

    /// Every file with one of `extensions` under `folder`, skipping folders named in `skipping`
    /// and folders whose names end in "Tests".
    private func scan(_ folder: URL, extensions: Set<String>, skipping: Set<String> = [],
                      skipFile: (URL) -> Bool = { _ in false }) throws -> [(file: String, path: String)] {
        var found: [(String, String)] = []
        let files = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: [.isDirectoryKey])
        while let file = files?.nextObject() as? URL {
            let name = file.lastPathComponent
            if (try? file.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true {
                if skipping.contains(name) || name.hasSuffix("Tests") || name.hasSuffix(".xcodeproj") { files?.skipDescendants() }
                continue
            }
            guard extensions.contains(file.pathExtension), !skipFile(file) else { continue }
            let text = try String(contentsOf: file, encoding: .utf8)
            for path in try paths(in: text) { found.append((name, path)) }
        }
        return found
    }

    /// The paths in `found` that no manifest path covers. A literal that is the start of a
    /// longer path built later counts when a manifest path starts with it, and a placeholder
    /// in the code stands for any one segment, so a path whose segment is a variable (an
    /// authentication method's collection, say) is covered by the entries that name each one.
    private func uncovered(_ found: [(file: String, path: String)], by manifest: [String]) -> [String] {
        found.compactMap { file, raw in
            if Self.notGraph[file + ": " + raw] != nil { return nil }
            let pattern = "^" + NSRegularExpression.escapedPattern(for: normalize(raw))
                .replacingOccurrences(of: NSRegularExpression.escapedPattern(for: "{x}"), with: "[^/]+")
            let covered = manifest.contains { $0.range(of: pattern, options: .regularExpression) != nil }
            return covered ? nil : file + ": " + raw
        }
    }

    private func kitPaths() throws -> [(file: String, path: String)] {
        try scan(packageRoot.appendingPathComponent("Sources"), extensions: ["swift"]) { $0.lastPathComponent.hasPrefix("Demo") }
    }

    /// The app targets' folders: everything under App/TenantKeepOnCall but the tests and the project.
    private var appFolder: URL { repositoryRoot.appendingPathComponent("App/TenantKeepOnCall") }

    private var watcherFolder: URL { repositoryRoot.appendingPathComponent("watch/function") }

    func testEveryGraphPathInTheKitsIsInTheManifest() throws {
        let paths = try kitPaths()
        XCTAssertGreaterThan(paths.count, 30, "the source scan found too little; the pattern is probably broken")
        let missing = uncovered(paths, by: try manifestPaths())
        XCTAssertTrue(missing.isEmpty, "Graph paths not in scripts/graph-watch/manifest.json, so the change watch cannot see them:\n" + missing.joined(separator: "\n"))
    }

    /// The app targets make no Graph request of their own today: the paths written there are
    /// labels for the diagnostics report, naming reads a Kit makes. The scan still covers
    /// every target folder, so a request written there later is caught.
    func testEveryGraphPathInTheAppTargetsIsInTheManifest() throws {
        for target in ["TenantKeepOnCall", "TenantKeepMac", "OnCallWatch Watch App", "OnCallComplications", "RelayNotificationService"] {
            let folder = appFolder.appendingPathComponent(target)
            let swift = (try? FileManager.default.contentsOfDirectory(atPath: folder.path))?.filter { $0.hasSuffix(".swift") } ?? []
            XCTAssertFalse(swift.isEmpty, "App/TenantKeepOnCall/" + target + " has no Swift files; if the target moved, point this scan at its new folder")
        }
        let paths = try scan(appFolder, extensions: ["swift"]) { $0.lastPathComponent.hasPrefix("Demo") }
        let missing = uncovered(paths, by: try manifestPaths())
        XCTAssertTrue(missing.isEmpty, "Graph paths in the app targets not in scripts/graph-watch/manifest.json:\n" + missing.joined(separator: "\n"))
    }

    func testEveryGraphPathTheWatcherReadsIsInTheManifestAsTheWatcher() throws {
        let paths = try scan(watcherFolder, extensions: ["cs"], skipping: ["bin", "obj", "tests"])
        XCTAssertGreaterThanOrEqual(paths.count, 6, "the watcher scan found too little; the pattern or the folder is probably wrong")
        let missing = uncovered(paths, by: try manifestPaths(kit: Self.watcherKit))
        XCTAssertTrue(missing.isEmpty, "Graph paths the watcher reads with no manifest entry whose kit is Watcher, so the change watch cannot name it:\n" + missing.joined(separator: "\n"))
    }

    func testTheScanCatchesAnUnlistedPath() throws {
        let manifest = try manifestPaths()
        XCTAssertFalse(manifest.contains { $0.hasPrefix(normalize("/teams/{id}/channels")) })
        XCTAssertTrue(manifest.contains { $0.hasPrefix(normalize("/v1.0/deviceManagement/managedDevices")) })
    }

    /// The scan run on text written the way each place writes a path: a new one is reported,
    /// a listed one is not.
    func testTheScanCatchesAnUnlistedPathInEachStyle() throws {
        let csharp = """
            using var page = await graph.GetAsync(tenantId, "/users/" + Uri.EscapeDataString(id) + "/joinedTeams?$select=id", ct);
            pages.Add(await graph.GetAsync(tenant.TenantId, $"/security/alerts_v2?$top={Size}&$filter=" + filter, ct));
            // "/users/commented/out" is not a request
            using var org = await graph.GetAsync(tenantId, "/organization?$select=displayName", ct);
            """
        let found = try paths(in: csharp).map(normalize)
        XCTAssertEqual(found, ["/users/{x}/joinedTeams", "/security/alerts_v2", "/organization"])
        let watcher = try manifestPaths(kit: Self.watcherKit)
        XCTAssertEqual(uncovered(found.map { ("Fixture.cs", $0) }, by: watcher), ["Fixture.cs: /users/{x}/joinedTeams", "Fixture.cs: /security/alerts_v2"])

        let swift = #"let page = try await graph.get("/v1.0/users/\(id)/joinedTeams", version: .v1)"#
        XCTAssertEqual(uncovered(try paths(in: swift).map { ("Fixture.swift", $0) }, by: try manifestPaths()),
                       [#"Fixture.swift: /v1.0/users/\(id)/joinedTeams"#])
    }

    /// A path under a top-level name the scan has never seen, a path written as Graph's full
    /// address, and a path split across two lines are each found and reported, while the
    /// addresses that are not a path to a resource are left alone.
    func testTheScanFindsAnyRootAFullAddressAndASplitPath() throws {
        let csharp = """
            using var apps = await graph.GetAsync(tenantId, "/deviceAppManagement/mobileApps?$select=id", ct);
            using var risky = await graph.GetAsync(tenantId, "/riskyUsers?$top=1", ct);
            using var teams = await graph.GetAsync(tenantId, "/users/" + Uri.EscapeDataString(id)
                + "/joinedTeams?$select=id", ct);
            static readonly string[] GraphScope = ["https://graph.microsoft.com/.default"];
            const string V1Root = "https://graph.microsoft.com/v1.0/";
            """
        XCTAssertEqual(try paths(in: csharp).map(normalize), ["/deviceAppManagement/mobileApps", "/riskyUsers", "/users/{x}/joinedTeams"])
        XCTAssertEqual(uncovered(try paths(in: csharp).map { ("Fixture.cs", $0) }, by: try manifestPaths(kit: Self.watcherKit)),
                       ["Fixture.cs: /deviceAppManagement/mobileApps?$select=id", "Fixture.cs: /riskyUsers?$top=1",
                        "Fixture.cs: /users/{x}/joinedTeams?$select=id"])

        let swift = """
            let probeURL = URL(string: "https://graph.microsoft.com/v1.0/users/" + id + "/joinedTeams")
            let scope = "https://graph.microsoft.com/" + permission
            let base = URL(string: "https://graph.microsoft.com")!
            """
        XCTAssertEqual(uncovered(try paths(in: swift).map { ("Fixture.swift", $0) }, by: try manifestPaths()),
                       ["Fixture.swift: /v1.0/users/{x}/joinedTeams"])
    }

    /// Every entry in the not-Graph list is still written where it says, so the list cannot
    /// keep a pass for a literal that has gone or changed.
    func testEveryNotGraphEntryIsStillInTheCode() throws {
        let all = try kitPaths()
            + scan(appFolder, extensions: ["swift"]) { $0.lastPathComponent.hasPrefix("Demo") }
            + scan(watcherFolder, extensions: ["cs"], skipping: ["bin", "obj", "tests"])
        let seen = Set(all.map { $0.file + ": " + $0.path })
        let stale = Self.notGraph.keys.filter { !seen.contains($0) }.sorted()
        XCTAssertTrue(stale.isEmpty, "entries in notGraph the scan no longer finds; remove them:\n" + stale.joined(separator: "\n"))
    }
}
