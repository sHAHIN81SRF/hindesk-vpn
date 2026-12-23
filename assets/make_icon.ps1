Add-Type -AssemblyName System.Drawing

$outPath = Join-Path $PSScriptRoot "icon.ico"
$sizes = @(16, 24, 32, 48, 64, 128, 256)
$entries = New-Object System.Collections.Generic.List[object]

foreach ($s in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $x0 = [float]($s * 0.50); $y0 = [float]($s * 0.06)
    $x1 = [float]($s * 0.86); $y1 = [float]($s * 0.20)
    $x2 = [float]($s * 0.86); $y2 = [float]($s * 0.47)
    $x3 = [float]($s * 0.50); $y3 = [float]($s * 0.94)
    $x4 = [float]($s * 0.14); $y4 = [float]($s * 0.47)
    $x5 = [float]($s * 0.14); $y5 = [float]($s * 0.20)

    $path.AddLine($x0, $y0, $x1, $y1)
    $path.AddLine($x1, $y1, $x2, $y2)
    $path.AddBezier($x2, $y2, [float]($s * 0.86), [float]($s * 0.72), [float]($s * 0.67), [float]($s * 0.85), $x3, $y3)
    $path.AddBezier($x3, $y3, [float]($s * 0.33), [float]($s * 0.85), [float]($s * 0.14), [float]($s * 0.72), $x4, $y4)
    $path.AddLine($x4, $y4, $x5, $y5)
    $path.CloseFigure()

    $cTop = [System.Drawing.Color]::FromArgb(255, 41, 137, 255)
    $cBot = [System.Drawing.Color]::FromArgb(255, 11, 95, 255)
    $pTop = [System.Drawing.PointF]::new([float]0, [float]0)
    $pBot = [System.Drawing.PointF]::new([float]0, [float]$s)
    $brush = [System.Drawing.Drawing2D.LinearGradientBrush]::new($pTop, $pBot, $cTop, $cBot)
    $g.FillPath($brush, $path)

    $penRimW = [Math]::Max([float]1.0, [float]($s * 0.032))
    $rimColor = [System.Drawing.Color]::FromArgb(95, 255, 255, 255)
    $penRim = New-Object System.Drawing.Pen $rimColor, $penRimW
    $g.DrawPath($penRim, $path)

    $penW = [Math]::Max([float]1.7, [float]($s * 0.115))
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), $penW
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round

    $pts = [System.Drawing.PointF[]]@(
        [System.Drawing.PointF]::new([float]($s * 0.32), [float]($s * 0.50)),
        [System.Drawing.PointF]::new([float]($s * 0.45), [float]($s * 0.64)),
        [System.Drawing.PointF]::new([float]($s * 0.69), [float]($s * 0.37))
    )
    $g.DrawLines($pen, $pts)

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $entries.Add(@{ Size = $s; Bytes = $ms.ToArray() }) | Out-Null

    $ms.Dispose()
    $pen.Dispose()
    $penRim.Dispose()
    $brush.Dispose()
    $path.Dispose()
    $g.Dispose()
    $bmp.Dispose()
}

$fs = [System.IO.File]::Open($outPath, [System.IO.FileMode]::Create)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$entries.Count)

$offset = [uint32](6 + 16 * $entries.Count)
foreach ($e in $entries) {
    $dim = if ($e.Size -ge 256) { [byte]0 } else { [byte]$e.Size }
    $bw.Write([byte]$dim)
    $bw.Write([byte]$dim)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]32)
    $bw.Write([uint32]$e.Bytes.Length)
    $bw.Write([uint32]$offset)
    $offset = [uint32]($offset + $e.Bytes.Length)
}
foreach ($e in $entries) {
    $bw.Write([byte[]]$e.Bytes)
}

$bw.Dispose()
$fs.Dispose()
Write-Host "Icon created: $outPath"