Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!ifdef SIGNED
 !uninstfinalize '"$%KNIGHTBUS_SIGN_PYTHON%" "$%KNIGHTBUS_SIGN_SCRIPT%" "%1"' = 0
!endif
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\KnightBusDesktop"
Name "KnightBus Desktop ${BUILD_VERSION}"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\KnightBus Desktop"
RequestExecutionLevel user
SetCompressor /SOLID lzma
!define MUI_WELCOMEPAGE_TEXT "Install the optional desktop manager for this account.$\r$\nA compatible KnightBus service and WebView2 runtime must be installed separately.$\r$\nQuit UI from the tray before updating. This installer never changes the shared service or USB drivers."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${PAYLOAD}\LICENSE"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
Section "Desktop"
 SetOutPath "$INSTDIR"
 File /r "${PAYLOAD}\*"
 WriteUninstaller "$INSTDIR\Uninstall.exe"
 CreateShortcut "$SMPROGRAMS\KnightBus Desktop.lnk" "$INSTDIR\knightbus-desktop.exe"
 WriteRegStr HKCU "${KEY}" "DisplayName" "KnightBus Desktop"
 WriteRegStr HKCU "${KEY}" "DisplayVersion" "${BUILD_VERSION}"
 WriteRegStr HKCU "${KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
SectionEnd
Section "Uninstall"
 # No daemon shutdown, driver removal, task, firewall or identity operations.
 Delete "$INSTDIR\knightbus-desktop.exe"
 IfFileExists "$INSTDIR\knightbus-desktop.exe" 0 removed
  MessageBox MB_ICONSTOP "Choose Quit UI in the KnightBus tray, then retry uninstall."
  Abort
 removed:
 Delete "$SMPROGRAMS\KnightBus Desktop.lnk"
 DeleteRegKey HKCU "${KEY}"
 Delete "$INSTDIR\LICENSE"
 Delete "$INSTDIR\INSTALL.md"
 Delete "$INSTDIR\releases.md"
 Delete "$INSTDIR\standalone.md"
 Delete "$INSTDIR\architecture.md"
 Delete "$INSTDIR\control-api.md"
 Delete "$INSTDIR\BUILD_VERSION"
 Delete "$INSTDIR\release.json"
 Delete "$INSTDIR\SHA256SUMS"
 Delete "$INSTDIR\sbom.spdx.json"
 Delete "$INSTDIR\dependency-licenses.json"
 Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
 RMDir /r "$INSTDIR\licenses"
 RMDir /r "$INSTDIR\sources"
 Delete "$INSTDIR\Uninstall.exe"
 RMDir "$INSTDIR"
SectionEnd
