import XCTest
import UIKit
import SwiftUI
import AVKit
import AVFoundation
import CoreVideo
import Darwin
@testable import NeutralProbe

final class NeutralProbeTests: XCTestCase {
    @MainActor func testNativeNavigationState() {
        let state = ProbeState()
        let host = UIHostingController(rootView: ProbeRoot(state: state))
        host.loadViewIfNeeded()
        XCTAssertNotNil(host.view)
        state.openDetail("A")
        state.tab = .library
        state.openDetail("B")
        state.tab = .home
        XCTAssertEqual(state.homePath, ["A"])
        XCTAssertEqual(state.libraryPath, ["B"])
        state.homePath.removeLast()
        XCTAssertTrue(state.homePath.isEmpty)
        state.compact = true
        state.showSheet = true
        XCTAssertTrue(state.compact && state.showSheet)
        // View/state contract, not a claim of gesture or VoiceOver acceptance.
    }

    @MainActor func testAVKitNativeControllerLifecycle() {
        let player = AVPlayer()
        let controller = AVPlayerViewController()
        controller.player = player
        controller.showsPlaybackControls = true
        controller.loadViewIfNeeded()
        XCTAssertTrue(controller.player === player)
        XCTAssertTrue(controller.showsPlaybackControls)
        NativePlayer.dismantleUIViewController(controller, coordinator: ())
        XCTAssertNil(controller.player)
    }

    @MainActor func testSilentGeneratedAssetSeek() async throws {
        // Asset is generated locally in the simulator sandbox, no external
        // media or audio. Different colors only prove timing, not optics.
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("synthetic.mp4")
        let writer = try AVAssetWriter(outputURL: url, fileType: .mp4)
        let input = AVAssetWriterInput(mediaType: .video, outputSettings: [
            AVVideoCodecKey: AVVideoCodecType.h264, AVVideoWidthKey: 64, AVVideoHeightKey: 64
        ])
        let adaptor = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: input,
            sourcePixelBufferAttributes: [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
                kCVPixelBufferWidthKey as String: 64, kCVPixelBufferHeightKey as String: 64])
        XCTAssertTrue(writer.canAdd(input)); writer.add(input)
        XCTAssertTrue(writer.startWriting()); writer.startSession(atSourceTime: .zero)
        guard let pool = adaptor.pixelBufferPool else { return XCTFail("Missing pool") }
        for index in 0..<4 {
            let clock = ContinuousClock()
            let deadline = clock.now + .seconds(3)
            while !input.isReadyForMoreMediaData && clock.now < deadline {
                try await Task.sleep(for: .milliseconds(20))
            }
            guard input.isReadyForMoreMediaData else { return XCTFail("Writer not ready") }
            var pixel: CVPixelBuffer?
            guard CVPixelBufferPoolCreatePixelBuffer(nil, pool, &pixel) == kCVReturnSuccess,
                  let pixel else { return XCTFail("Pixel creation") }
            CVPixelBufferLockBaseAddress(pixel, [])
            if let base = CVPixelBufferGetBaseAddress(pixel) {
                memset(base, Int32(40 + index * 30), CVPixelBufferGetDataSize(pixel))
            }
            CVPixelBufferUnlockBaseAddress(pixel, [])
            XCTAssertTrue(adaptor.append(pixel, withPresentationTime: CMTime(value: Int64(index), timescale: 2)))
        }
        writer.endSession(atSourceTime: CMTime(seconds: 2, preferredTimescale: 600))
        input.markAsFinished()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            writer.finishWriting { continuation.resume() }
        }
        XCTAssertEqual(writer.status, .completed)
        let asset = AVURLAsset(url: url)
        let duration = try await asset.load(.duration)
        XCTAssertGreaterThan(duration.seconds, 1)
        let audioTracks = try await asset.loadTracks(withMediaType: .audio)
        XCTAssertTrue(audioTracks.isEmpty)
        let item = AVPlayerItem(asset: asset)
        let player = AVPlayer(playerItem: item)
        let controller = AVPlayerViewController()
        controller.player = player
        defer { NativePlayer.dismantleUIViewController(controller, coordinator: ()) }
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(8)
        while item.status == .unknown && clock.now < deadline {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(item.status, .readyToPlay)
        let target = CMTime(seconds: 0.5, preferredTimescale: 600)
        let sought = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            player.seek(to: target, toleranceBefore: .zero, toleranceAfter: .zero) { continuation.resume(returning: $0) }
        }
        XCTAssertTrue(sought)
        XCTAssertEqual(player.currentTime().seconds, 0.5, accuracy: 0.15)
        player.play(); player.pause()
        XCTAssertEqual(player.rate, 0)
    }
}
