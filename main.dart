import 'dart:async';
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
  Timer? timer;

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
      // like the desktop, keep checking so the QR code appears by itself
      timer = Timer.periodic(const Duration(seconds: 2), (_) => refresh());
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
    String? ip;
    var best = 0;
    for (final i in list) {
      // never offer the mobile data or VPN address
      if (i.name.startsWith('pdp') || i.name.startsWith('utun') || i.name.startsWith('ipsec')) continue;
      final rank = i.name.startsWith('bridge') ? 3 : i.name == 'en0' ? 2 : 1;
      for (final a in i.addresses) {
        if (rank > best && !a.isLoopback && !a.address.startsWith('169.254')) {
          best = rank;
          ip = a.address;
        }
      }
    }
    final next = ip == null ? '' : 'http://$ip:8765/s/${state['token']}/';
    if (mounted && next != link) setState(() => link = next);
  }

  void choose() => showModalBottomSheet(
      context: context,
      builder: (c) => SafeArea(
              child: Column(mainAxisSize: MainAxisSize.min, children: [
            for (final option in ['Files', 'Photos and videos'])
              ListTile(
                  title: Text(option),
                  onTap: () {
                    Navigator.pop(c);
                    add(option == 'Files' ? openFiles() : ImagePicker().pickMultipleMedia());
                  })
          ])));

  void noInternet() => showDialog(
      context: context,
      builder: (c) => const AlertDialog(
          title: Text('Internet sharing'),
          content: Text('This works only in the Windows app for now. On iPhone, share over Wi-Fi or your hotspot.')));

  Future<void> add(Future<List<XFile>> picker) async {
    for (final x in await picker) {
      final id = secret(8);
      Directory('$base/shared/$id').createSync(recursive: true);
      var name = x.name;
      if (name.startsWith('image_picker')) {
        final t = DateTime.now().toString().substring(0, 19).replaceAll(':', '-');
        name = 'Photo $t-${id.substring(0, 4)}.${name.split('.').last}';
      }
      files[id] = name;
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
    timer?.cancel();
    server?.close(force: true);
    super.dispose();
  }

  Widget button(String text, VoidCallback? onTap, {bool main = false}) => FilledButton(
      style: FilledButton.styleFrom(
          backgroundColor: main ? teal : const Color(0xFFDFE7F1),
          foregroundColor: main ? Colors.white : navy,
          padding: const EdgeInsets.symmetric(horizontal: 12),
          textStyle: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(3))),
      onPressed: onTap,
      child: Text(text));

  Widget field(String text) => Container(
      width: double.infinity,
      padding: const EdgeInsets.all(8),
      decoration: BoxDecoration(color: Colors.white, border: Border.all(color: const Color(0xFFB7AFA3))),
      child: SelectableText(text, style: const TextStyle(fontFamily: 'Courier', fontSize: 12, color: navy)));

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
          title: Row(children: [
            Image.asset('assets/logo.png', width: 36),
            const SizedBox(width: 10),
            const Text('Inter-Send', style: TextStyle(fontWeight: FontWeight.bold))
          ]),
          actions: const [
            Center(child: Padding(padding: EdgeInsets.only(right: 14), child: Text('Share from your phone', style: TextStyle(color: amber, fontSize: 12))))
          ],
          bottom: const PreferredSize(preferredSize: Size.fromHeight(3), child: ColoredBox(color: amber, child: SizedBox(height: 3, width: double.infinity)))),
      body: !ready
          ? const Center(child: CircularProgressIndicator())
          : ListView(padding: const EdgeInsets.all(14), children: [
              if (error.isNotEmpty) Text(error, style: const TextStyle(color: Colors.red)),
              Row(children: [
                const Expanded(child: Text('Add your files here to share them', style: TextStyle(color: navy, fontWeight: FontWeight.bold, fontSize: 16))),
                IconButton(
                    onPressed: () => setState(() => preview = !preview),
                    icon: Icon(preview ? Icons.visibility_outlined : Icons.visibility_off_outlined, color: preview ? Colors.black : Colors.red)),
              ]),
              Container(
                  height: 180,
                  decoration: BoxDecoration(color: Colors.white, border: Border.all(color: const Color(0xFFC7D2E0), width: 2)),
                  child: ListView(padding: EdgeInsets.zero, children: [
                    for (final id in files.keys.cast<String>())
                      InkWell(
                          onTap: () => setState(() => selected = id),
                          child: Container(
                              color: id == sel ? teal : null,
                              padding: const EdgeInsets.all(8),
                              child: Text('${files[id]}  (${human(fileOf(id).lengthSync())})', style: TextStyle(color: id == sel ? Colors.white : navy))))
                  ])),
              Wrap(spacing: 6, children: [
                button('Add files', choose, main: true),
                button('Stop sharing', sel == null ? null : () => remove(sel)),
                button('Set PIN', setPin),
                button('View log', viewLog),
              ]),
              Text('Sharing ${human(total)}. PIN: ${state['pin'] == null ? 'off' : 'on'}', style: const TextStyle(color: navy)),
              const SizedBox(height: 6),
              field(sel == null ? 'Select a file to see its SHA-256' : 'SHA-256: ${hashes[sel] ?? 'calculating...'}'),
              if (preview)
                SizedBox(
                    height: 150,
                    child: Center(
                        child: sel == null
                            ? const Text('Click a file to preview it')
                            : isImage(files[sel])
                                ? Image.file(fileOf(sel), height: 140, cacheHeight: 280)
                                : const Text('No preview for this file'))),
              const Divider(height: 28),
              const Text('Anyone with this link can get the files', style: TextStyle(color: navy)),
              Align(alignment: Alignment.centerLeft, child: button('Reset link', resetLink)),
              if (link.isEmpty)
                const SizedBox(height: 210, child: Center(child: Text('Turn on your hotspot and connect the other device, or join Wi-Fi.', textAlign: TextAlign.center)))
              else
                Center(child: QrImageView(data: link, size: 210, backgroundColor: Colors.white)),
              const SizedBox(height: 8),
              field(link.isEmpty ? 'Waiting for a network...' : link),
              Wrap(spacing: 6, children: [
                button('Copy link', link.isEmpty ? null : () => Clipboard.setData(ClipboardData(text: link)), main: true),
                button('Start internet sharing', noInternet),
              ]),
              if (wrong > 0) Text('⚠ Wrong PIN attempts since opening: $wrong. See View log.', style: const TextStyle(color: Colors.red)),
              const Text('Keep this app open while others download.'),
            ]),
    );
  }
}
