# Inter-Send

Free, open-source file sharing straight from your PC with a link or QR code. Made in Ghana.

## Features
- Drag in files. They are shared where they are, without copying.
- Receivers only need a web browser.
- Works over Wi-Fi or a hotspot without mobile data.
- Optional internet sharing (needs data and a PIN).
- PIN with lockout, wrong-PIN logging and link reset.
- SHA-256 check before saving (files up to 500 MB).

## Install (Windows)
Download `Inter-Send-Setup.exe` from this repository's **Releases** page. It is not code-signed yet, so Windows may show "Unknown publisher".

## Limits
- Wi-Fi sharing uses plain HTTP and is not encrypted. Use networks you trust.
- Internet sharing goes through Cloudflare's quick tunnel, which has no uptime guarantee.
- Your PC must stay on with Inter-Send open.

## Build it yourself
Install Python 3 and Inno Setup 6, then run `build.bat`. An early iPhone version is in `main.dart`, built by the GitHub Actions workflow.

## We would love your feedback
- Is the app useful to you? What is confusing or broken?
- Would you like mobile versions (Android or iPhone)?
- Would you like macOS or Linux versions?

Open an **Issue** on GitHub or email asirajoseph4@gmail.com.

## Licence
MIT, see `LICENSE`. Please don't publish modified versions under the Inter-Send name or logo. Credits are in `THIRD_PARTY.md`.
