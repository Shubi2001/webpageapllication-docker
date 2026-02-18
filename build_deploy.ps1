# Build script for IIS deployment
# Copies application files to a deploy folder, excluding dev artifacts

$SourceDir = $PSScriptRoot
$DeployDir = Join-Path $SourceDir "deploy"
$DeployAppDir = Join-Path $DeployDir "SPPMWA2"

# Folders/files to exclude
$Exclude = @(
    "__pycache__",
    ".git",
    "venv",
    "env",
    ".env",
    "*.pyc",
    "*.pyo",
    "*.db",
    "deploy",
    ".gitignore",
    "DEPLOY_IIS.md"
)

Write-Host "Building deployment package..." -ForegroundColor Cyan
Write-Host "Source: $SourceDir" -ForegroundColor Gray
Write-Host "Output: $DeployDir" -ForegroundColor Gray

# Create deploy directory
if (Test-Path $DeployDir) {
    Remove-Item $DeployDir -Recurse -Force
}
New-Item -ItemType Directory -Path $DeployAppDir -Force | Out-Null

# Copy files
$items = Get-ChildItem -Path $SourceDir -Force | Where-Object {
    $name = $_.Name
    $excluded = $false
    foreach ($pattern in $Exclude) {
        if ($name -like $pattern -or $name -eq $pattern) {
            $excluded = $true
            break
        }
    }
    -not $excluded
}

foreach ($item in $items) {
    $dest = Join-Path $DeployAppDir $item.Name
    if ($item.PSIsContainer) {
        Copy-Item -Path $item.FullName -Destination $dest -Recurse -Force
    } else {
        Copy-Item -Path $item.FullName -Destination $dest -Force
    }
    Write-Host "  Copied: $($item.Name)" -ForegroundColor DarkGray
}

# Remove __pycache__ from copied folders
Get-ChildItem -Path $DeployAppDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem -Path $DeployAppDir -Recurse -Filter "*.pyc" | Remove-Item -Force -ErrorAction SilentlyContinue

# Copy .env.example as .env.template for reference
if (Test-Path (Join-Path $SourceDir ".env.example")) {
    Copy-Item (Join-Path $SourceDir ".env.example") (Join-Path $DeployAppDir ".env.example")
}

# Copy deployment docs
Copy-Item (Join-Path $SourceDir "DEPLOY_IIS.md") (Join-Path $DeployDir "DEPLOY_IIS.md") -Force

Write-Host ""
Write-Host "Deployment package ready at: $DeployDir" -ForegroundColor Green
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  1. Copy contents of $DeployAppDir to your IIS server" -ForegroundColor White
Write-Host "  2. Create .env from .env.example with production values" -ForegroundColor White
Write-Host "  3. Update web.config paths for your server" -ForegroundColor White
Write-Host "  4. Run: pip install -r requirements.txt" -ForegroundColor White
Write-Host "  5. Follow DEPLOY_IIS.md for full setup" -ForegroundColor White
