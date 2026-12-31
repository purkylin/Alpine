import Foundation
import AlpineFFI

private final class Sink {
    let write: @Sendable ([Data]) -> Bool
    init(_ write: @escaping @Sendable ([Data]) -> Bool) { self.write = write }
}

/// Serialize start, push and stop on one queue. The writer executes on Alpine's worker.
public final class AlpineEngine {
    /// Opaque local CA record. Only persist in the device-only Keychain.
    public static func newDebugIdentity() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 4096)
        let count = bytes.withUnsafeMutableBufferPointer {
            alpine_create_debug_identity($0.baseAddress, $0.count)
        }
        guard count > 0, count <= bytes.count else { throw Failure.start }
        return Data(bytes.prefix(count))
    }

    public static var activeFlows: (tcp: Int, udp: Int) {
        let counts = alpine_active_flows()
        return (Int(counts >> 32), Int(counts & 0xffff_ffff))
    }

    public enum Failure: Error { case start, closed }
    private var handle: OpaquePointer?
    private let sink: Sink

    public init(configuration: Data, write: @escaping @Sendable ([Data]) -> Bool) throws {
        sink = Sink(write)
        let context = UInt(bitPattern: Unmanaged.passUnretained(sink).toOpaque())
        handle = configuration.withUnsafeBytes { bytes in
            alpine_start(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, context) { id, raw, count in
                // Drain bridged objects after each batch on the long-lived Rust worker.
                return autoreleasepool {
                    guard let raw, let pointer = UnsafeRawPointer(bitPattern: id) else { return false }
                    let sink = Unmanaged<Sink>.fromOpaque(pointer).takeUnretainedValue()
                    var packets = [Data]()
                    var index = 0
                    while index + 2 <= count {
                        let size = Int(raw[index]) * 256 + Int(raw[index + 1])
                        index += 2
                        guard size > 0, index + size <= count else { return false }
                        packets.append(Data(bytes: raw + index, count: size))
                        index += size
                    }
                    return index == count && sink.write(packets)
                }
            }
        }
        guard handle != nil else { throw Failure.start }
    }

    /// Build an index in a new temporary file. Publish by atomic rename only.
    public static func indexGeo(_ data: Data, site: Bool, destination: URL) -> Bool {
        destination.withUnsafeFileSystemRepresentation { path in
            data.withUnsafeBytes { raw in
                alpine_index_geo(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, site, path)
            }
        }
    }

    public static func frame(_ packets: [Data]) -> Data {
        var result = Data()
        for packet in packets where (1...1500).contains(packet.count) {
            result.append(UInt8(packet.count >> 8))
            result.append(UInt8(truncatingIfNeeded: packet.count))
            result.append(packet)
        }
        return result
    }

    /// Retain and retry any unconsumed suffix before reading more packets.
    public func push(_ batch: Data) throws -> Int {
        guard let handle else { throw Failure.closed }
        let n = batch.withUnsafeBytes {
            alpine_push(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        }
        guard n >= 0 else { throw Failure.closed }
        return n
    }

    #if os(macOS)
    public static func routeLog(enabled: Bool) -> Data {
        guard enabled else {
            _ = alpine_route_log(nil, 0)
            return Data()
        }
        var buffer = Data(count: 32768)
        let count = buffer.withUnsafeMutableBytes {
            alpine_route_log($0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        }
        return buffer.prefix(count)
    }

    /// Update the outbound for future flows without replacing the stack.
    public func reload(configuration: Data) throws {
        guard handle != nil else { throw Failure.closed }
        let accepted = configuration.withUnsafeBytes {
            alpine_reload($0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        }
        guard accepted else { throw Failure.start }
    }
    #endif

    public func stop() {
        if let handle {
            alpine_stop(handle)
            self.handle = nil
        }
    }
    deinit { stop() }
}

extension AlpineEngine {
    /// Parse a Clash provider or a plain/base64 list of share links without starting a tunnel.
    #if os(macOS)
    public static func parseClash(_ data: Data) -> Data? {
        data.withUnsafeBytes { bytes in
            guard let raw = alpine_parse_clash(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count) else { return nil }
            defer { alpine_free_nodes(raw) }
            return Data(bytes: raw, count: strlen(raw))
        }
    }
    #endif
    public static func parseNodes(_ data: Data) -> Data? {
        data.withUnsafeBytes { bytes in
            guard let raw = alpine_parse_nodes(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count) else { return nil }
            defer { alpine_free_nodes(raw) }
            return Data(bytes: raw, count: strlen(raw))
        }
    }
}
