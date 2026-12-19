@echo off
chcp 65001 >nul
echo ============================================================
echo  正在編譯 SMTP TLS 診斷與錯誤分析工具 (SmtpTlsAnalyzer)
echo  目標平台: Windows 10 x64 免安裝單一執行檔 (Self-Contained)
echo ============================================================

dotnet publish src\SmtpTlsAnalyzer.App\SmtpTlsAnalyzer.App.csproj ^
  -c Release ^
  -r win-x64 ^
  --self-contained true ^
  -p:PublishSingleFile=true ^
  -p:IncludeNativeLibrariesForSelfExtract=true ^
  -p:EnableCompressionInSingleFile=true ^
  -p:DebugType=None ^
  -p:DebugSymbols=false ^
  -o publish\SmtpTlsAnalyzer

if %ERRORLEVEL% NEQ 0 (
    echo [錯誤] 編譯失敗，請確認已安裝 .NET 8 SDK。
    pause
    exit /b %ERRORLEVEL%
)

copy /Y README.md publish\SmtpTlsAnalyzer\README.md >nul
if exist samples (
    xcopy /E /I /Y samples publish\SmtpTlsAnalyzer\samples >nul
)

echo.
echo [完成] 單檔執行檔已輸出至: publish\SmtpTlsAnalyzer\SmtpTlsAnalyzer.exe
pause
