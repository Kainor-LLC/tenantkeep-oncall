import Foundation

// One signed-in session's connection, shared by every reader of that session: the Graph
// client and the services built on it, the device inventory, the name lookups and PIM.
//
// Why it exists: when the session ends, on a sign-out or a switch of organization, its
// URLSession is invalidated, and a request created on an invalidated URLSession raises an
// Objective-C exception that stops the app. A reader can still be running then: the device
// list's fill asks a cut-off page again after a wait, the Graph client asks a 429 again after
// Graph's Retry-After, and a screen of the session that ended can still be finishing a read.
// A check of a flag before `session.data(for:)` leaves a gap between the check and the
// task's creation in which the invalidation can land (loop task 33's review, R2-3). Here the
// check and the creation are one step under one lock, and `end()` takes the same lock before
// it invalidates: a task created before the end is cancelled by the invalidation, and none is
// created after it (loop task 35).

/// What a request asked of a connection that has ended fails with, before anything is sent.
public struct SessionConnectionEnded: Error, Sendable, Equatable {
    public init() {}
}

public final class SessionConnection: @unchecked Sendable {
    /// The URLSession underneath. Private, so nothing outside this type can create a request
    /// on it: every request goes through `data(for:)`, which creates none after `end()`. A
    /// reader that sent through it directly could start one on the invalidated URLSession
    /// and stop the app (loop task 35's review; C1).
    private let urlSession: URLSession
    private let lock = NSLock()
    private var ended = false

    public init(_ urlSession: URLSession) {
        self.urlSession = urlSession
    }

    /// Whether the session this connection belongs to has ended.
    public var hasEnded: Bool { lock.withLock { ended } }

    /// The session has ended: nothing more is started on this connection, then the URLSession
    /// is invalidated. `cancellingInFlight` true cancels the requests still out, as a sign-out
    /// or a switch does; false lets them finish, as the watch's background session does when
    /// the screens take over. Safe to call more than once and from any thread.
    public func end(cancellingInFlight: Bool = true) {
        let first: Bool = lock.withLock {
            defer { ended = true }
            return !ended
        }
        guard first else { return }
        if cancellingInFlight {
            urlSession.invalidateAndCancel()
        } else {
            urlSession.finishTasksAndInvalidate()
        }
    }

    /// Sends one request, as `URLSession.data(for:)` does: it fails with `URLError.cancelled`
    /// when the calling task is cancelled or the connection is ended while it is out. On a
    /// connection that has ended it creates nothing and throws `SessionConnectionEnded`.
    public func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        let running = RunningTask()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<(Data, URLResponse), Error>) in
                // The check and the task's creation in one step: `end()` cannot land between.
                let task: URLSessionDataTask? = lock.withLock {
                    guard !ended else { return nil }
                    let task = urlSession.dataTask(with: request) { data, response, error in
                        if let error {
                            continuation.resume(throwing: error)
                        } else if let data, let response {
                            continuation.resume(returning: (data, response))
                        } else {
                            continuation.resume(throwing: URLError(.badServerResponse))
                        }
                    }
                    task.resume()
                    return task
                }
                guard let task else {
                    continuation.resume(throwing: SessionConnectionEnded())
                    return
                }
                running.started(task)
            }
        } onCancel: {
            running.cancel()
        }
    }
}

/// The one task a `data(for:)` call started, so the calling task's cancellation reaches it
/// whether it comes before or after the task exists.
private final class RunningTask: @unchecked Sendable {
    private let lock = NSLock()
    private var task: URLSessionDataTask?
    private var cancelled = false

    func started(_ task: URLSessionDataTask) {
        let cancelNow: Bool = lock.withLock {
            self.task = task
            return cancelled
        }
        if cancelNow { task.cancel() }
    }

    func cancel() {
        let task: URLSessionDataTask? = lock.withLock {
            cancelled = true
            return self.task
        }
        task?.cancel()
    }
}
