@echo off
echo.
echo =====================================
echo  API Discovery Agent Setup Script
echo =====================================
echo.

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python 3.8+ and try again
    pause
    exit /b 1
)

echo ✅ Python detected
echo.

REM Create virtual environment
echo 🔧 Creating virtual environment...
python -m venv venv
if errorlevel 1 (
    echo ERROR: Failed to create virtual environment
    pause
    exit /b 1
)

echo ✅ Virtual environment created
echo.

REM Activate virtual environment
echo 🔄 Activating virtual environment...
call venv\Scripts\activate.bat

REM Install requirements
echo 📦 Installing dependencies...
pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies
    pause
    exit /b 1
)

echo ✅ Dependencies installed
echo.

REM Create .env file if it doesn't exist
if not exist ".env" (
    echo 📝 Creating .env configuration file...
    copy .env.example .env
    echo.
    echo ⚠️  IMPORTANT: Please edit .env file and add your Gemini API key:
    echo    GEMINI_API_KEY=your_api_key_here
    echo.
    echo You can get a Gemini API key from: https://ai.google.dev/
    echo.
)

REM Create output directory
if not exist "output" (
    echo 📁 Creating output directory...
    mkdir output
)

echo.
echo =====================================
echo  Setup Complete! 
echo =====================================
echo.
echo Next steps:
echo 1. Edit .env file with your Gemini API key
echo 2. Start VAmPI: docker run -p 5000:5000 erev0s/vampi
echo 3. Run tests: python test_setup.py
echo 4. Run discovery: python main.py
echo.
echo For help: python main.py --help
echo.
pause
