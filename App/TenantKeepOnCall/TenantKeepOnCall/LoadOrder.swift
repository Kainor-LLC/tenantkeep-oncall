import Foundation

/// Which of a list's loads the screen shows.
///
/// A list's `load()` runs in its view's `.task` or `.refreshable`, and SwiftUI cancels that
/// when the view goes or is built again. On the open iPhone Duo the shell is built again as
/// the fold is read, so a first load was cancelled while the new view's ran, and the
/// cancelled one, ending last, left "Couldn't load" over the rows the other had read
/// (finding D1). A load that was cancelled, or that a newer load overtook, shows nothing.
///
/// Kept by a model on the main actor, and asked on the load's own task.
struct LoadOrder {
    /// The loads out, oldest first. The last is the one the screen waits for.
    private var running: [Int] = []
    /// How many loads have begun.
    private(set) var begun = 0

    var isLoading: Bool { !running.isEmpty }

    mutating func begin() -> Int {
        begun += 1
        running.append(begun)
        return begun
    }

    /// Whether `load` may still show something: not cancelled, and no newer load is out.
    func isCurrent(_ load: Int) -> Bool { !Task.isCancelled && running.last == load }

    /// `load` has ended. True when what it came to is the screen's to show, and then the
    /// loads it overtook are done with too. A cancelled load leaves the screen to whichever
    /// load before it is still out.
    mutating func ended(_ load: Int) -> Bool {
        let shows = isCurrent(load)
        running.removeAll { shows ? $0 <= load : $0 == load }
        return shows
    }
}
