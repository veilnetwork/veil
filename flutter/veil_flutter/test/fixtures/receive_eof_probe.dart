import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:veil_flutter/src/client.dart';

Future<void> main() async {
  final library = DynamicLibrary.open(Platform.environment['VEIL_FFI_DYLIB']!);
  int read(String name) => library
      .lookupFunction<Int32 Function(), int Function()>('fixture_$name')();
  final client = await VeilClient.connect('controlled-receive-stand');
  final app =
      await client.bind(namespace: 'test', name: 'receive', endpointId: 1);
  try {
    final events = client.events().toList();
    final messages =
        await app.messages().toList().timeout(const Duration(seconds: 2));
    final status = await events.timeout(const Duration(seconds: 2));
    if (messages.length != 2 ||
        messages[0].data.single != 42 ||
        messages[1].data.isNotEmpty) {
      throw StateError('native datagrams did not drain before EOF');
    }
    if (status.length != 2 ||
        status.first.sessionCount != 3 ||
        status.last.sdkReceiveStatus?.endReason != 1 ||
        status.last.sdkReceiveStatus?.counters[1] != 2) {
      throw StateError('event stream did not drain and report EOF');
    }
    if (read('freed') != 4) {
      throw StateError('native owned buffers not released exactly once');
    }
    if ((await app.messages().toList()).isNotEmpty ||
        (await client.events().toList()).isNotEmpty) {
      throw StateError('ended streams reopened');
    }
  } finally {
    await app.close();
    await app.close();
    await client.close();
    await client.close();
  }
  if (read('app_closed') != 1 || read('client_closed') != 1) {
    throw StateError('handle ownership changed');
  }
  stdout.writeln('datagrams and events drained, EOF delivered, buffers freed');
}
