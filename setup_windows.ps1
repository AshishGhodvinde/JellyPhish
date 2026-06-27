# JellyPhish Windows Setup Script
# Run this in PowerShell as Administrator

Write-Host "🪼 JellyPhish Setup for Windows" -ForegroundColor Cyan
Write-Host "=================================" -ForegroundColor Cyan

# Check if Python is installed
Write-Host "`n1. Checking Python installation..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    Write-Host "✅ Found: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "❌ Python not found. Please install Python 3.10+ from https://python.org" -ForegroundColor Red
    exit 1
}

# Check if pip is available
Write-Host "`n2. Checking pip..." -ForegroundColor Yellow
try {
    $pipVersion = pip --version 2>&1
    Write-Host "✅ Found: $pipVersion" -ForegroundColor Green
} catch {
    Write-Host "❌ pip not found. Please ensure pip is installed with Python" -ForegroundColor Red
    exit 1
}

# Navigate to backend directory
Write-Host "`n3. Setting up backend..." -ForegroundColor Yellow
Set-Location "backend"

# Install dependencies
Write-Host "Installing Python dependencies..." -ForegroundColor Yellow
pip install -r requirements.txt

if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Failed to install dependencies" -ForegroundColor Red
    exit 1
}
Write-Host "✅ Dependencies installed successfully" -ForegroundColor Green

# Train URL model
Write-Host "`n4. Training URL classification model..." -ForegroundColor Yellow
python ..\ml_models\train_url_model.py

if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ URL model training failed" -ForegroundColor Red
    exit 1
}
Write-Host "✅ URL model trained successfully" -ForegroundColor Green

# Train text model
Write-Host "`n5. Training text classification model..." -ForegroundColor Yellow
python ..\ml_models\train_text_model.py

if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Text model training failed" -ForegroundColor Red
    exit 1
}
Write-Host "✅ Text model trained successfully" -ForegroundColor Green

# Go back to root directory
Set-Location ".."

# Test setup
Write-Host "`n6. Running setup verification..." -ForegroundColor Yellow
python test_setup.py

Write-Host "`n🎉 Setup Complete!" -ForegroundColor Green
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "1. Run: cd backend && uvicorn app:app --reload --port 8000" -ForegroundColor White
Write-Host "2. Open Chrome -> Extensions -> Load Unpacked -> Select 'extension' folder" -ForegroundColor White
Write-Host "3. Test the extension!" -ForegroundColor White