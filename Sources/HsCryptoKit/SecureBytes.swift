import Foundation

/// Fixed-size byte buffer for secret material. The memory is allocated manually and wiped with `memset_s`
/// before it is released. Contents are reachable only through the closure-based accessors, so the buffer never
/// hands out a `Data` or `Array` copy that would outlive it. Do not copy the bytes out of the closures.
///
/// Intentionally not `Sendable`, not `Codable` and without a `description`.
public final class SecureBytes {
    public let count: Int

    private let pointer: UnsafeMutableRawPointer
    private let deallocator: (UnsafeMutableRawPointer, Int) -> Void

    /// Creates a zero-filled buffer.
    public convenience init(count: Int) {
        self.init(count: count, deallocator: { pointer, _ in pointer.deallocate() })
    }

    /// Creates a buffer holding a copy of `bytes`.
    public convenience init(copying bytes: UnsafeRawBufferPointer) {
        self.init(count: bytes.count)

        if let baseAddress = bytes.baseAddress, bytes.count > 0 {
            pointer.copyMemory(from: baseAddress, byteCount: bytes.count)
        }
    }

    init(count: Int, deallocator: @escaping (UnsafeMutableRawPointer, Int) -> Void) {
        precondition(count >= 0, "Count must not be negative")

        self.count = count
        self.deallocator = deallocator
        pointer = UnsafeMutableRawPointer.allocate(byteCount: max(count, 1), alignment: MemoryLayout<UInt64>.alignment)
        pointer.initializeMemory(as: UInt8.self, repeating: 0, count: max(count, 1))
    }

    deinit {
        memset_s(pointer, count, 0, count)
        deallocator(pointer, count)
    }

    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: pointer, count: count))
    }

    public func withUnsafeMutableBytes<R>(_ body: (UnsafeMutableRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeMutableRawBufferPointer(start: pointer, count: count))
    }
}
