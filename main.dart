import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:wakelock_plus/wakelock_plus.dart';

void main() => runApp(MaterialApp(
    title: 'Inter-Send',
    theme: ThemeData(colorSchemeSeed: const Color(0xFF0B7285)),
    home: const Home()));

String secret(int n) {
  final r = Random.secure();
  return List.generate(n, (_) => r.nextInt(36).toRadixString(36)).join();
}

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  final token = secret(24), session = secret(32);
  final pin = List.generate(6, (_) => Random.secure().nextInt(10)).join();
  final List<XFile> files = [];
  HttpServer? server;
  String link = '', error = '';
  int fails = 0;
  DateTime lockedUntil = DateTime(0);

  @override
  void initState() {
    super.initState();
    start();
  }

  Future<void> start() async {
    try {
      final s = await HttpServer.bind(InternetAddress.anyIPv4, 8765);
      s.listen((r) => handle(r).catchError((_) {}));
      server = s;
      await refresh();
      await WakelockPlus.enable(); // keeps the screen on while the app is open
    } catch (e) {
      setState(() => error = 'Could not start sharing: $e');
    }
  }

  Future<void> refresh() async {
    final list = await NetworkInterface.list(type: InternetAddressType.IPv4);
    // en0 is Wi-Fi, bridge is the iPhone's own hotspot
    final local = list.where((i) => i.name == 'en0' || i.name.startsWith('bridge'));
    setState(() => link = local.isEmpty
        ? ''
        : 'http://${local.first.addresses.first.address}:8765/s/$token/');
  }

  Future<void> add() async {
    final picked = await openFiles();
    setState(() => files.addAll(picked));
    await refresh();
  }

  Future<void> handle(HttpRequest q) async {
    final res = q.response;
    final p = q.uri.pathSegments;
    if (p.length < 2 || p[0] != 's' || p[1] != token) {
      res.statusCode = 404;
      return res.close();
    }
    res.headers.set('Cache-Control', 'no-store');
    var note = 'Enter the PIN shown on the sender\'s phone.';
    if (q.method == 'POST') {
      if (DateTime.now().isBefore(lockedUntil)) {
        note = 'Too many wrong tries. Wait 5 minutes.';
      } else {
        final body = await utf8.decoder.bind(q).join();
        if (Uri.splitQueryString(body)['pin'] == pin) {
          fails = 0;
          res.cookies.add(Cookie('sid', session)..path = '/s/$token/');
          res.statusCode = 303;
          res.headers.set('Location', '/s/$token/');
          return res.close();
        }
        note = 'Wrong PIN.';
        if (++fails >= 5) {
          fails = 0;
          lockedUntil = DateTime.now().add(const Duration(minutes: 5));
        }
      }
    }
    if (!q.cookies.any((c) => c.name == 'sid' && c.value == session)) {
      return page(res, '<p>$note</p><form method=post><input name=pin inputmode=numeric required> <button>Open</button></form>');
    }
    if (p.length == 4 && p[2] == 'f') {
      final i = int.tryParse(p[3]) ?? -1;
      if (i >= 0 && i < files.length) return send(q, files[i]);
      res.statusCode = 404;
      return res.close();
    }
    const esc = HtmlEscape();
    final rows = [
      for (var i = 0; i < files.length; i++)
        '<p><a href="f/$i">${esc.convert(files[i].name)}</a></p>'
    ].join();
    return page(res, rows.isEmpty ? '<p>No files yet. Refresh shortly.</p>' : rows);
  }

  Future<void> page(HttpResponse res, String body) {
    res.headers.contentType = ContentType.html;
    res.write('<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
        '<body style="font:18px sans-serif;padding:1rem"><h1>Inter-Send</h1>$body');
    return res.close();
  }

  Future<void> send(HttpRequest q, XFile x) async {
    final res = q.response, file = File(x.path), size = await file.length();
    var from = 0;
    final m = RegExp(r'^bytes=(\d+)-$').firstMatch(q.headers.value('range') ?? '');
    if (m != null && int.parse(m[1]!) < size) {
      from = int.parse(m[1]!);
      res.statusCode = 206;
      res.headers.set('Content-Range', 'bytes $from-${size - 1}/$size');
    }
    res.headers.contentType = ContentType.binary;
    res.headers.set('Accept-Ranges', 'bytes');
    res.headers.set('Content-Disposition', "attachment; filename*=UTF-8''${Uri.encodeComponent(x.name)}");
    res.contentLength = size - from;
    await res.addStream(file.openRead(from));
    await res.close();
  }

  @override
  void dispose() {
    server?.close(force: true);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Inter-Send')),
        floatingActionButton: FloatingActionButton.extended(
            onPressed: add, icon: const Icon(Icons.add), label: const Text('Add files')),
        body: ListView(padding: const EdgeInsets.fromLTRB(20, 20, 20, 90), children: [
          if (error.isNotEmpty) Text(error),
          if (link.isEmpty)
            const Text('Join Wi-Fi or turn on your hotspot, then tap Refresh.')
          else ...[
            Center(child: QrImageView(data: link, size: 220, backgroundColor: Colors.white)),
            SelectableText(link, textAlign: TextAlign.center),
          ],
          TextButton(onPressed: refresh, child: const Text('Refresh')),
          Text('PIN: $pin', textAlign: TextAlign.center, style: const TextStyle(fontSize: 26)),
          const Text('Keep this app open while others download.', textAlign: TextAlign.center),
          for (final f in files)
            ListTile(
                title: Text(f.name),
                trailing: IconButton(
                    icon: const Icon(Icons.close),
                    onPressed: () => setState(() => files.remove(f)))),
        ]),
      );
}
