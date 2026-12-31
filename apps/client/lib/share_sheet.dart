part of 'main.dart';

// ---------------------------------------------------------------------------
// Gozar Share & QR transfer UI (export sheet + full-screen QR scanner).
// Transfers any config or full multi-hop chain (with embedded hop profiles)
// cleanly between two Gozar phones via `gozar://v1/...` link or QR code.
// ---------------------------------------------------------------------------

Future<void> _showGozarShareSheet(
  BuildContext context, {
  required GozarShareBundle bundle,
  String? rawUri,
}) async {
  final link = bundle.encode();
  final fitsQr = link.length <= GozarShareBundle.qrMaxChars;
  final kindLabel = switch (bundle.kind) {
    GozarShareKind.profile => tr('پروفایل', 'Profile'),
    GozarShareKind.aether => 'Aether',
    GozarShareKind.lantern => 'Lantern',
    GozarShareKind.psiphon => 'Psiphon',
    GozarShareKind.proton => 'Proton VPN',
    GozarShareKind.chain => tr('زنجیره', 'Chain'),
  };
  final hopCount = bundle.kind == GozarShareKind.chain
      ? ((bundle.data['hops'] as List?)?.length ?? 0)
      : 0;
  final depCount = bundle.deps.length;
  final subtitle = bundle.kind == GozarShareKind.chain
      ? tr(
          '$hopCount هاپ${depCount > 0 ? ' · شامل $depCount پروفایل همراه' : ''}',
          '$hopCount hops${depCount > 0 ? ' · $depCount embedded profile(s)' : ''}',
        )
      : bundle.kind == GozarShareKind.proton
          ? tr(
              'تمام تنظیمات بدون اطلاعات حساب شخصی',
              'All settings (without personal account credentials)',
            )
          : tr(
              'شامل تمام تنظیمات کامل پروفایل',
              'Includes all profile settings',
            );

  await showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: Colors.transparent,
    builder: (ctx) => Container(
      margin: const EdgeInsets.fromLTRB(12, 0, 12, 12),
      padding: EdgeInsets.fromLTRB(
        18,
        14,
        18,
        18 + MediaQuery.of(ctx).viewPadding.bottom,
      ),
      decoration: BoxDecoration(
        color: _panel,
        borderRadius: BorderRadius.circular(26),
        border: Border.all(color: _strokeSoft),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.45),
            blurRadius: 32,
            offset: const Offset(0, 12),
          ),
        ],
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 38,
            height: 4,
            decoration: BoxDecoration(
              color: _stroke,
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              Container(
                width: 40,
                height: 40,
                decoration: BoxDecoration(
                  color: _accent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(13),
                  border: Border.all(color: _accent.withValues(alpha: 0.28)),
                ),
                child: Icon(Icons.qr_code_2_rounded, color: _accent, size: 22),
              ),
              const SizedBox(width: 11),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      bundle.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '$kindLabel · $subtitle',
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(color: _textDim, fontSize: 11),
                    ),
                  ],
                ),
              ),
              IconButton(
                tooltip: tr('بستن', 'Close'),
                icon: const Icon(Icons.close_rounded, size: 20),
                onPressed: () => Navigator.pop(ctx),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (fitsQr)
            Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(20),
              ),
              child: QrImageView(
                data: link,
                version: QrVersions.auto,
                size: 228,
                backgroundColor: Colors.white,
                errorCorrectionLevel: QrErrorCorrectLevel.L,
                gapless: true,
              ),
            )
          else
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: _amber.withValues(alpha: 0.1),
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: _amber.withValues(alpha: 0.3)),
              ),
              child: Text(
                tr(
                  'حجم این زنجیره برای QR تکی زیاد است (${link.length} کاراکتر). از دکمهٔ «کپی لینک انتقال» استفاده کن.',
                  'This bundle is too large for a single QR (${link.length} chars). Use “Copy transfer link”.',
                ),
                textAlign: TextAlign.center,
                style: const TextStyle(color: _amber, fontSize: 11.5),
              ),
            ),
          const SizedBox(height: 10),
          Text(
            tr(
              'اندازهٔ لینک فشرده: ${link.length} بایت · قابل اسکن در بخش «افزودن لینک»',
              'Compressed link size: ${link.length} bytes · import via “Add link / Scan QR”',
            ),
            style: const TextStyle(color: _textDim, fontSize: 10.5),
          ),
          const SizedBox(height: 14),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: _bgDeep,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: _strokeSoft),
            ),
            child: Text(
              link,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              textDirection: TextDirection.ltr,
              style: const TextStyle(
                color: _textDim,
                fontSize: 11,
                fontFamily: 'monospace',
              ),
            ),
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              Expanded(
                child: FilledButton.icon(
                  onPressed: () async {
                    await Clipboard.setData(ClipboardData(text: link));
                    if (!ctx.mounted) return;
                    Navigator.pop(ctx);
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(
                        content: Text(
                          tr(
                            'لینک انتقال کامل Gozar کپی شد',
                            'Gozar transfer link copied',
                          ),
                        ),
                      ),
                    );
                  },
                  icon: const Icon(Icons.copy_rounded, size: 18),
                  label: Text(tr('کپی لینک انتقال', 'Copy Gozar link')),
                ),
              ),
              if (rawUri != null && rawUri.trim().isNotEmpty) ...[
                const SizedBox(width: 8),
                OutlinedButton.icon(
                  onPressed: () async {
                    await Clipboard.setData(ClipboardData(text: rawUri.trim()));
                    if (!ctx.mounted) return;
                    Navigator.pop(ctx);
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(
                        content: Text(
                          tr('لینک خام کپی شد', 'Raw URI copied'),
                        ),
                      ),
                    );
                  },
                  icon: const Icon(Icons.link_rounded, size: 17),
                  label: Text(tr('لینک خام', 'Raw URI')),
                ),
              ],
            ],
          ),
        ],
      ),
    ),
  );
}

Future<String?> _showGozarQrScanner(BuildContext context) async {
  return Navigator.of(context).push<String>(
    MaterialPageRoute(
      fullscreenDialog: true,
      builder: (_) => const _GozarQrScannerPage(),
    ),
  );
}

class _GozarQrScannerPage extends StatefulWidget {
  const _GozarQrScannerPage();

  @override
  State<_GozarQrScannerPage> createState() => _GozarQrScannerPageState();
}

class _GozarQrScannerPageState extends State<_GozarQrScannerPage> {
  final MobileScannerController _ctrl = MobileScannerController(
    detectionSpeed: DetectionSpeed.noDuplicates,
  );
  bool _handled = false;
  bool _torch = false;

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  void _onDetect(BarcodeCapture capture) {
    if (_handled) return;
    for (final barcode in capture.barcodes) {
      final value = barcode.rawValue?.trim() ?? '';
      if (value.isNotEmpty) {
        _handled = true;
        Navigator.of(context).pop(value);
        return;
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.black,
      body: Stack(
        children: [
          MobileScanner(
            controller: _ctrl,
            onDetect: _onDetect,
            errorBuilder: (ctx, err) => Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(Icons.videocam_off_rounded,
                        color: _red, size: 42),
                    const SizedBox(height: 12),
                    Text(
                      tr(
                        'دسترسی به دوربین در دسترس نیست. مجوز دوربین را بررسی کن.',
                        'Camera unavailable. Check camera permission.',
                      ),
                      textAlign: TextAlign.center,
                      style: const TextStyle(color: Colors.white),
                    ),
                    const SizedBox(height: 16),
                    FilledButton(
                      onPressed: () => Navigator.of(context).pop(),
                      child: Text(tr('بازگشت', 'Back')),
                    ),
                  ],
                ),
              ),
            ),
          ),
          // Soft dark mask with centered scan frame
          Center(
            child: Container(
              width: 248,
              height: 248,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(24),
                border: Border.all(color: _accent, width: 2.5),
              ),
            ),
          ),
          SafeArea(
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              child: Row(
                children: [
                  IconButton.filledTonal(
                    onPressed: () => Navigator.of(context).pop(),
                    icon: const Icon(Icons.close_rounded),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      tr('اسکن QR کد کانفیگ یا زنجیره', 'Scan config or chain QR'),
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        color: Colors.white,
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                  IconButton.filledTonal(
                    onPressed: () async {
                      await _ctrl.toggleTorch();
                      if (mounted) setState(() => _torch = !_torch);
                    },
                    icon: Icon(
                      _torch ? Icons.flash_on_rounded : Icons.flash_off_rounded,
                    ),
                  ),
                  const SizedBox(width: 6),
                  IconButton.filledTonal(
                    onPressed: () => _ctrl.switchCamera(),
                    icon: const Icon(Icons.cameraswitch_rounded),
                  ),
                ],
              ),
            ),
          ),
          Align(
            alignment: Alignment.bottomCenter,
            child: SafeArea(
              child: Padding(
                padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 10,
                  ),
                  decoration: BoxDecoration(
                    color: Colors.black.withValues(alpha: 0.65),
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Text(
                    tr(
                      'QR کد gozar:// یا لینک‌هایی مثل vless:// را جلوی دوربین بگیر',
                      'Point camera at a gozar:// or vless:// QR code',
                    ),
                    textAlign: TextAlign.center,
                    style: const TextStyle(color: Colors.white, fontSize: 11.5),
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
