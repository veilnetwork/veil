import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:veil_flutter/src/abi_contract.dart' as abi;

void main() {
  test('native callback EOF closes Dart streams after admitted data', () async {
    final temp = await Directory.systemTemp.createTemp('veil-receive-eof-');
    try {
      final library =
          '${temp.path}/receive-eof.${Platform.isMacOS ? 'dylib' : 'so'}';
      final build = await Process.run('clang', [
        Platform.isMacOS ? '-dynamiclib' : '-shared',
        '-fPIC',
        '-DXVEIL_TEST_ABI_HASH="${abi.veilAbiContractHash}"',
        'test/fixtures/receive_eof.c',
        '-o',
        library,
      ]);
      expect(build.exitCode, 0, reason: '${build.stderr}');
      final flutter = await Process.run('which', ['flutter']);
      expect(flutter.exitCode, 0);
      final sdk =
          File((flutter.stdout as String).trim()).resolveSymbolicLinksSync();
      final dart = '${File(sdk).parent.path}/cache/dart-sdk/bin/dart';
      final probe = await Process.run(dart, [
        '--packages=.dart_tool/package_config.json',
        'test/fixtures/receive_eof_probe.dart',
      ], environment: {
        'VEIL_FFI_DYLIB': library
      });
      expect(probe.exitCode, 0, reason: '${probe.stdout}\n${probe.stderr}');
      expect(
          probe.stdout,
          contains(
              'datagrams and events drained, EOF delivered, buffers freed'));
    } finally {
      await temp.delete(recursive: true);
    }
  }, skip: !(Platform.isMacOS || Platform.isLinux));
}
