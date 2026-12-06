import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:veil_flutter/src/abi_contract.dart' as abi;

void main() {
  test('blocked native stream write leaves Dart responsive and preserves FIFO',
      () async {
    final temp = await Directory.systemTemp.createTemp('veil-stream-worker-');
    try {
      final library =
          '${temp.path}/stream-worker.${Platform.isMacOS ? 'dylib' : 'so'}';
      final built = await Process.run('clang', [
        Platform.isMacOS ? '-dynamiclib' : '-shared',
        '-fPIC',
        '-pthread',
        '-DXVEIL_TEST_ABI_HASH="${abi.veilAbiContractHash}"',
        'test/fixtures/stream_write_blocking.c',
        '-o',
        library,
      ]);
      expect(built.exitCode, 0, reason: '${built.stderr}');
      final flutter = await Process.run('which', ['flutter']);
      expect(flutter.exitCode, 0);
      final sdk =
          File((flutter.stdout as String).trim()).resolveSymbolicLinksSync();
      final dart = '${File(sdk).parent.path}/cache/dart-sdk/bin/dart';
      final probe = await Process.run(dart, [
        '--packages=.dart_tool/package_config.json',
        'test/fixtures/stream_write_worker_probe.dart',
      ], environment: {
        'VEIL_FFI_DYLIB': library
      });
      expect(probe.exitCode, 0, reason: '${probe.stdout}\n${probe.stderr}');
      expect(probe.stdout, contains('responsive event loop, FIFO bytes'));
      final progress = await Process.run(dart, [
        '--packages=.dart_tool/package_config.json',
        'test/fixtures/stream_write_progress_probe.dart',
      ], environment: {
        'VEIL_FFI_DYLIB': library
      });
      expect(progress.exitCode, 0,
          reason: '${progress.stdout}\n${progress.stderr}');
      expect(progress.stdout,
          contains('native progress, responsive UI, FIFO bytes and FIN'));

      // The existing fixture above has no new symbol: it exercises fallback.
      // A second ABI-matched fixture proves the single-call progress callback
      // is live on the worker thread, including a blocked/failed write.
      final nativeLibrary =
          '${temp.path}/stream-progress.${Platform.isMacOS ? 'dylib' : 'so'}';
      final nativeBuilt = await Process.run('clang', [
        Platform.isMacOS ? '-dynamiclib' : '-shared',
        '-fPIC',
        '-pthread',
        '-DVEIL_TEST_NATIVE_PROGRESS=1',
        '-DXVEIL_TEST_ABI_HASH="${abi.veilAbiContractHash}"',
        'test/fixtures/stream_write_blocking.c',
        '-o',
        nativeLibrary,
      ]);
      expect(nativeBuilt.exitCode, 0, reason: '${nativeBuilt.stderr}');
      final nativeProgress = await Process.run(dart, [
        '--packages=.dart_tool/package_config.json',
        'test/fixtures/stream_write_progress_probe.dart',
      ], environment: {
        'VEIL_FFI_DYLIB': nativeLibrary,
        'VEIL_TEST_NATIVE_PROGRESS': '1',
      });
      expect(nativeProgress.exitCode, 0,
          reason: '${nativeProgress.stdout}\n${nativeProgress.stderr}');
      expect(nativeProgress.stdout,
          contains('native progress, responsive UI, FIFO bytes and FIN'));
    } finally {
      await temp.delete(recursive: true);
    }
  },
      skip: !(Platform.isMacOS || Platform.isLinux),
      timeout: const Timeout(Duration(seconds: 30)));
}
