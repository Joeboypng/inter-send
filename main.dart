import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:ui' as ui;
import 'package:crypto/crypto.dart';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:image_picker/image_picker.dart';
import 'package:path_provider/path_provider.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:wakelock_plus/wakelock_plus.dart';
import 'web.dart'; // generated from intersend.py at build time

const navy = Color(0xFF14213D), amber = Color(0xFFFCA311), teal = Color(0xFF0B7285), mist = Color(0xFFF3F6FA);
const esc = HtmlEscape();

void main() => runApp(MaterialApp(
    title: 'Inter-Send',
    debugShowCheckedModeBanner: false,
    theme: ThemeData(colorSchemeSeed: teal, scaffoldBackgroundColor: mist),
    home: const Home()));

String secret(int bytes) {
  final r = Random.secure();
  return List.generate(bytes, (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
}

String pinHash(String pin, String salt) {
  var d = utf8.encode('$salt$pin') as List<int>;
  for (var i = 0; i < 20000; i++) {
    d = sha256.convert(d).bytes;
  }
  return base64Encode(d);
}

String human(num n) {
  for (final u in ['B', 'KB', 'MB', 'GB']) {
    if (n < 1024) return '${n.toStringAsFixed(1)} $u';
    n /= 1024;
  }
  return '${n.toStringAsFixed(1)} TB';
}

bool isImage(String name) => RegExp(r'\.(png|jpe?g|gif|webp|bmp|heic)$', caseSensitive: false).hasMatch(name);

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  late String base;
  Map<String, dynamic> state = {'token': secret(16), 'pin': null, 'files': {}};
  final hashes = <String, String>{}, sessions = <String>{};
  final fails = <String, List<int>>{}; // ip -> [count, time]
  int wrong = 0;
  String link = '', error = '';
  String? selected;
  bool ready = false, preview = true;
  HttpServer? server;

  Map get files => state['files'] as Map;
  File fileOf(String id) => File('$base/shared/$id/${files[id]}');
  File get logFile => File('$base/downloads.log');
  void save() => File('$base/config.json').writeAsStringSync(jsonEncode(state));
  void log(String line) => logFile.writeAsStringSync('${DateTime.now()} | $line\n', mode: FileMode.append);

  @override
  void initState() {
    super.initState();
    start();
  }

  Future<void> start() async {
    try {
      base = (await getApplicationDocumentsDirectory()).path;
      final c = File('$base/config.json');
      if (c.existsSync()) state = jsonDecode(c.readAsStringSync());
      files.removeWhere((id, _) => !fileOf(id).existsSync());
      save();
      for (final id in files.keys) {
        hashFile(id);
      }
      final s = await HttpServer.bind(InternetAddress.anyIPv4, 8765);
      s.listen((r) => handle(r).catchError((_) {}));
      server = s;
      await WakelockPlus.enable();
      await refresh();
    } catch (e) {
      error = 'Could not start sharing: $e';
    }
    if (mounted) setState(() => ready = true);
  }

  Future<void> hashFile(String id) async {
    final d = await sha256.bind(fileOf(id).openRead()).first;
    if (mounted) setState(() => hashes[id] = d.toString());
  }

  Future<void> refresh() async {
    final list = await NetworkInterface.list(type: InternetAddressType.IPv4);
    // en0 is Wi-Fi, bridge is the iPhone's own hotspot
    final local = list.where((i) => i.name == 'en0' || i.name.startsWith('bridge'));
    setState(() => link = local.isEmpty ? '' : 'http://${local.first.addresses.first.address}:8765/s/${state['token']}/');
  }

  Future<void> add(Future<List<XFile>> picker) async {
    for (final x in await picker) {
      final id = secret(8);
      Directory('$base/shared/$id').createSync(recursive: true);
      files[id] = x.name;
      // iOS hands over a temporary copy; move it rather than copy it again
      await File(x.path).rename(fileOf(id).path);
      selected = id;
      hashFile(id);
    }
    save();
    await refresh();
  }

  void remove(String id) {
    fileOf(id).parent.deleteSync(recursive: true);
    setState(() {
      files.remove(id);
      if (selected == id) selected = null;
    });
    save();
  }

  Future<void> setPin() async {
    final box = TextEditingController();
    final pin = await showDialog<String>(
        context: context,
        builder: (c) => AlertDialog(
                title: const Text('PIN (6+ characters, empty turns it off)'),
                content: TextField(controller: box, obscureText: true, autofocus: true),
                actions: [TextButton(onPressed: () => Navigator.pop(c, box.text), child: const Text('OK'))]));
    if (pin == null || (pin.isNotEmpty && pin.length < 6)) return;
    final salt = secret(16);
    setState(() => state['pin'] = pin.isEmpty ? null : [salt, pinHash(pin, salt)]);
    sessions.clear();
    save();
  }

  void resetLink() {
    state['token'] = secret(16);
    fails.clear();
    sessions.clear();
    save();
    refresh();
  }

  void viewLog() => showDialog(
      context: context,
      builder: (c) => AlertDialog(
          title: const Text('Log'),
          content: SingleChildScrollView(child: Text(logFile.existsSync() ? logFile.readAsStringSync() : 'Nothing logged yet.'))));

  Future<void> handle(HttpRequest q) async {
    final res = q.response, p = q.uri.pathSegments, token = state['token'];
    if (p.length < 2 || p[0] != 's' || p[1] != token) {
      res.statusCode = 404;
      return res.close();
    }
    res.headers.set('Cache-Control', 'no-store');
    res.headers.set('Referrer-Policy', 'no-referrer');
    final pin = state['pin'];
    if (q.method == 'POST') {
      final ip = q.connectionInfo?.remoteAddress.address ?? '?';
      final now = DateTime.now().millisecondsSinceEpoch;
      fails.removeWhere((_, v) => now - v[1] > 300000);
      if ((fails[ip]?[0] ?? 0) >= 5 || fails.values.fold(0, (a, v) => a + v[0]) >= 30) {
        return pinForm(res, 429, 'Too many wrong tries. Wait 5 minutes.');
      }
      if (q.contentLength < 0 || q.contentLength > 200) return res.close();
      final typed = Uri.splitQueryString(await utf8.decodeStream(q))['pin'] ?? '';
      if (pin != null && pinHash(typed, pin[0]) != pin[1]) {
        final tries = (fails[ip]?[0] ?? 0) + 1;
        fails[ip] = [tries, now];
        log('WRONG PIN | $ip | try $tries${tries >= 5 ? ' | now blocked for 5 minutes' : ''}');
        setState(() => wrong++);
        return pinForm(res, 401, 'Wrong PIN.');
      }
      final sid = secret(24);
      sessions.add(sid);
      res.cookies.add(Cookie('sid', sid)..path = '/s/$token/');
      res.statusCode = 303;
      res.headers.set('Location', '/s/$token/');
      return res.close();
    }
    if (pin != null && !q.cookies.any((c) => c.name == 'sid' && sessions.contains(c.value))) {
      return pinForm(res, 200, 'Enter the PIN from the sender.');
    }
    if (p.length == 4 && files.containsKey(p[3])) {
      if (p[2] == 'v') return thumbnail(res, fileOf(p[3]));
      if (p[2] == 'f') return send(q, p[3]);
    }
    if (p.length > 2 && p[2].isNotEmpty) {
      res.statusCode = 404;
      return res.close();
    }
    var rows = files.keys.map((id) => card(id as String)).join();
    if (rows.isNotEmpty) {
      rows = '<p><button onclick="document.body.classList.toggle(\'off\')">&#128065; Show or hide previews</button></p>$rows$verifyJs';
    }
    return page(res, rows.isEmpty ? '<p>No files are being shared right now.</p>' : rows);
  }

  String card(String id) {
    final name = esc.convert(files[id]), size = fileOf(id).lengthSync(), d = hashes[id];
    var c = '<section>';
    if (isImage(files[id])) c += "<img src='v/$id' alt='' loading=lazy onerror='this.remove()'>";
    c += "<a href='f/$id' download>$name (${human(size)})</a>";
    if (d == null) return '$c<small>Calculating SHA-256. Refresh in a moment.</small></section>';
    return "$c<small>SHA-256: $d</small><p><input placeholder='Hash from sender (optional)'> "
        "<button data-hash=$d data-url='f/$id' data-name='$name' data-size=$size onclick='verify(this)'>Verify</button> "
        "<output></output></p></section>";
  }

  Future<void> pinForm(HttpResponse res, int status, String note) {
    res.statusCode = status;
    return page(res, '<p>$note</p><form method=post><input name=pin type=password required> <button>Open files</button></form>');
  }

  Future<void> page(HttpResponse res, String body) {
    res.headers.contentType = ContentType.html;
    res.write('<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
        '<title>Inter-Send</title><style>$webCss</style><header>$webMark Inter-Send</header><main>$body</main>');
    return res.close();
  }

  Future<void> thumbnail(HttpResponse res, File f) async {
    try {
      final codec = await ui.instantiateImageCodec(await f.readAsBytes(), targetWidth: 360);
      final image = (await codec.getNextFrame()).image;
      final data = await image.toByteData(format: ui.ImageByteFormat.png);
      res.headers.contentType = ContentType('image', 'png');
      res.add(data!.buffer.asUint8List());
    } catch (_) {
      res.statusCode = 404;
    }
    await res.close();
  }

  Future<void> send(HttpRequest q, String id) async {
    final res = q.response, file = fileOf(id), size = file.lengthSync(), etag = '"$id-$size"';
    var from = 0;
    final m = RegExp(r'^bytes=(\d+)-$').firstMatch(q.headers.value('range') ?? '');
    if (m != null && int.parse(m[1]!) < size && (q.headers.value('if-range') ?? etag) == etag) {
      from = int.parse(m[1]!);
      res.statusCode = 206;
      res.headers.set('Content-Range', 'bytes $from-${size - 1}/$size');
    }
    res.headers.contentType = ContentType.binary;
    res.headers.set('Accept-Ranges', 'bytes');
    res.headers.set('ETag', etag);
    res.headers.set('X-Content-Type-Options', 'nosniff');
    res.headers.set('Content-Disposition', "attachment; filename*=UTF-8''${Uri.encodeComponent(files[id])}");
    res.contentLength = size - from;
    final ip = q.connectionInfo?.remoteAddress.address ?? '?', name = files[id];
    var result = 'complete';
    try {
      if (q.method != 'HEAD') await res.addStream(file.openRead(from));
      await res.close();
    } catch (_) {
      result = 'stopped early';
    }
    if (q.method != 'HEAD') log('$ip | $name | $result');
  }

  @override
  void dispose() {
    server?.close(force: true);
    super.dispose();
  }

  Widget button(String text, VoidCallback onTap, {bool main = false}) => FilledButton(
      style: FilledButton.styleFrom(backgroundColor: main ? teal : const Color(0xFFDFE7F1), foregroundColor: main ? Colors.white : navy),
      onPressed: onTap,
      child: Text(text));

  @override
  Widget build(BuildContext context) {
    final sel = selected;
    var total = 0;
    if (ready) {
      for (final id in files.keys) {
        total += fileOf(id as String).lengthSync();
      }
    }
    return Scaffold(
      appBar: AppBar(
          backgroundColor: navy,
          foregroundColor: Colors.white,
          title: Row(children: [Image.asset('assets/logo.png', width: 34), const SizedBox(width: 10), const Text('Inter-Send')]),
          actions: [
            IconButton(
                onPressed: () => setState(() => preview = !preview),
                icon: Icon(preview ? Icons.visibility : Icons.visibility_off, color: preview ? Colors.white : Colors.red))
          ],
          bottom: const PreferredSize(preferredSize: Size.fromHeight(3), child: ColoredBox(color: amber, child: SizedBox(height: 3, width: double.infinity)))),
      body: !ready
          ? const Center(child: CircularProgressIndicator())
          : ListView(padding: const EdgeInsets.all(14), children: [
              if (error.isNotEmpty) Text(error, style: const TextStyle(color: Colors.red)),
              Wrap(spacing: 6, children: [
                button('Add files', () => add(openFiles()), main: true),
                button('Add photos', () => add(ImagePicker().pickMultipleMedia()), main: true),
                button('Set PIN', setPin),
                button('View log', viewLog),
              ]),
              for (final id in files.keys.cast<String>())
                Card(
                    color: Colors.white,
                    child: ListTile(
                        selected: id == sel,
                        onTap: () => setState(() => selected = id),
                        title: Text('${files[id]}'),
                        subtitle: Text(human(fileOf(id).lengthSync())),
                        trailing: IconButton(icon: const Icon(Icons.close), onPressed: () => remove(id)))),
              Text('Sharing ${human(total)}. PIN: ${state['pin'] == null ? 'off' : 'on'}'),
              if (sel != null) SelectableText('SHA-256: ${hashes[sel] ?? 'calculating...'}', style: const TextStyle(fontSize: 12)),
              if (sel != null && preview)
                isImage(files[sel]) ? Image.file(fileOf(sel), height: 180, cacheHeight: 360) : const Text('No preview for this file'),
              const Divider(),
              const Text('Anyone with this link can get the files', textAlign: TextAlign.center),
              if (link.isEmpty)
                const Text('Join Wi-Fi or turn on your hotspot, then tap Refresh.', textAlign: TextAlign.center)
              else ...[
                Center(child: QrImageView(data: link, size: 210, backgroundColor: Colors.white)),
                SelectableText(link, textAlign: TextAlign.center),
              ],
              Wrap(alignment: WrapAlignment.center, spacing: 6, children: [
                button('Copy link', () => Clipboard.setData(ClipboardData(text: link)), main: true),
                button('Reset link', resetLink),
                button('Refresh', refresh),
              ]),
              if (wrong > 0) Text('⚠ Wrong PIN attempts since opening: $wrong. See View log.', style: const TextStyle(color: Colors.red)),
              const Text('Keep this app open while others download.', textAlign: TextAlign.center),
            ]),
    );
  }
}
