# Renders orvex-icon.svg's geometry to a 1024px PNG with GDI+ (no extra tools
# needed on Windows), then regenerates every platform icon with the Tauri CLI:
#
#   powershell -ExecutionPolicy Bypass -File src-tauri/icons/source/render-icon.ps1
#   npx tauri icon src-tauri/icons/source/orvex-icon-1024.png
#
# Keep the numbers in sync with orvex-icon.svg.
Add-Type -AssemblyName System.Drawing
$size = 1024
$out = Join-Path $PSScriptRoot "orvex-icon-1024.png"

$bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.Clear([System.Drawing.Color]::Transparent)

function Hex($h) { [System.Drawing.ColorTranslator]::FromHtml($h) }

# Ink tile with rounded corners (x=40, w=944, r=208) and a hairline edge.
$x = 40; $w = 944; $r = 208; $d = $r * 2
$tile = New-Object System.Drawing.Drawing2D.GraphicsPath
$tile.AddArc($x, $x, $d, $d, 180, 90)
$tile.AddArc($x + $w - $d, $x, $d, $d, 270, 90)
$tile.AddArc($x + $w - $d, $x + $w - $d, $d, $d, 0, 90)
$tile.AddArc($x, $x + $w - $d, $d, $d, 90, 90)
$tile.CloseFigure()
$g.FillPath((New-Object System.Drawing.SolidBrush (Hex "#0e1115")), $tile)
$g.DrawPath((New-Object System.Drawing.Pen (Hex "#2e3843"), 8), $tile)

# Ring: centre (445, 512), radius 200, stroke 72.
$ring = New-Object System.Drawing.Pen (Hex "#dcd8cc"), 72
$g.DrawEllipse($ring, 445 - 200, 512 - 200, 400, 400)

# Block cursor on the ring's baseline.
$g.FillRectangle((New-Object System.Drawing.SolidBrush (Hex "#84c3ac")), 705, 598, 110, 150)

$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
"wrote $out"
