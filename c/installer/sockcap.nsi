;
; sockcap.nsi — NSIS installer for the SockCap C port (64-bit Windows).
;
; Build (Linux or Windows):
;     makensis -DVERSION=0.1.0 sockcap.nsi
; or via the Makefile:
;     make installer CROSS=x86_64-w64-mingw32-
;
; Expects the Windows binaries to already be built in ../build:
;     inject.dll, sc_forward.exe
; and the docs/config next to the project root (../).
;

;--------------------------------------------------------------------
; Settings
;--------------------------------------------------------------------
!ifndef VERSION
  !define VERSION "0.1.0"
!endif
; BUILDDIR may be overridden from the Makefile (per-toolchain output dir).
!ifndef BUILDDIR
  !define BUILDDIR "..\build\win"
!endif

!define APPNAME     "SockCap"
!define PUBLISHER   "SockCap (FreeCap C port)"
!define ROOTDIR     ".."
!define UNINSTKEY   "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}"

Name "${APPNAME} ${VERSION}"
OutFile "${BUILDDIR}\SockCap-Setup-${VERSION}.exe"
Unicode True

; 64-bit install location; requires elevation to write to Program Files.
InstallDir "$PROGRAMFILES64\${APPNAME}"
InstallDirRegKey HKLM "Software\${APPNAME}" "InstallDir"
RequestExecutionLevel admin

;--------------------------------------------------------------------
; Modern UI
;--------------------------------------------------------------------
!include "MUI2.nsh"
!include "x64.nsh"

!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_LICENSE "LICENSE.txt"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

;--------------------------------------------------------------------
; Sections
;--------------------------------------------------------------------
Section "Core files (required)" SecCore
  SectionIn RO

  SetOutPath "$INSTDIR"
  File "${BUILDDIR}\inject.dll"
  File "${BUILDDIR}\sockcap.exe"
  File "${BUILDDIR}\sockcap_gui.exe"
  File "${BUILDDIR}\sc_forward.exe"
  File "${ROOTDIR}\README.md"
  File "/oname=sockcap.conf.example" "${ROOTDIR}\sockcap.conf.example"
  File "LICENSE.txt"

  ; Install a working config only if the user doesn't already have one,
  ; so upgrades never clobber local settings.
  IfFileExists "$INSTDIR\sockcap.conf" +2 0
    CopyFiles /SILENT "$INSTDIR\sockcap.conf.example" "$INSTDIR\sockcap.conf"

  ; Remember install dir and write Add/Remove Programs metadata.
  WriteRegStr HKLM "Software\${APPNAME}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayName"     "${APPNAME}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayVersion"  "${VERSION}"
  WriteRegStr HKLM "${UNINSTKEY}" "Publisher"       "${PUBLISHER}"
  WriteRegStr HKLM "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayIcon"     "$INSTDIR\sockcap_gui.exe"
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoRepair" 1

  WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

Section "Start Menu shortcuts" SecShortcuts
  CreateDirectory "$SMPROGRAMS\${APPNAME}"
  CreateShortCut  "$SMPROGRAMS\${APPNAME}\SockCap.lnk"            "$INSTDIR\sockcap_gui.exe"
  CreateShortCut  "$SMPROGRAMS\${APPNAME}\Edit configuration.lnk" "notepad.exe" "$INSTDIR\sockcap.conf"
  CreateShortCut  "$SMPROGRAMS\${APPNAME}\README.lnk"             "$INSTDIR\README.md"
  CreateShortCut  "$SMPROGRAMS\${APPNAME}\Uninstall.lnk"         "$INSTDIR\uninstall.exe"
SectionEnd

Section "Set SOCKCAP_CONFIG (machine-wide)" SecEnv
  ; Point the injected DLL and tools at the installed config by default.
  WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" \
      "SOCKCAP_CONFIG" "$INSTDIR\sockcap.conf"
  ; Broadcast the change so new processes pick it up.
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
SectionEnd

;--------------------------------------------------------------------
; Component descriptions
;--------------------------------------------------------------------
LangString DESC_Core      ${LANG_ENGLISH} "inject.dll, sc_forward.exe, config and docs."
LangString DESC_Short     ${LANG_ENGLISH} "Start Menu shortcuts."
LangString DESC_Env       ${LANG_ENGLISH} "Set SOCKCAP_CONFIG so tools find the config automatically."
LangString DESC_Core      ${LANG_RUSSIAN} "inject.dll, sc_forward.exe, конфиг и документация."
LangString DESC_Short     ${LANG_RUSSIAN} "Ярлыки в меню Пуск."
LangString DESC_Env       ${LANG_RUSSIAN} "Задать SOCKCAP_CONFIG, чтобы утилиты находили конфиг автоматически."

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore}      $(DESC_Core)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecShortcuts} $(DESC_Short)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecEnv}       $(DESC_Env)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

;--------------------------------------------------------------------
; Init: force 64-bit view so $PROGRAMFILES64 / HKLM are the real ones.
;--------------------------------------------------------------------
Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "This build of ${APPNAME} requires 64-bit Windows."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

;--------------------------------------------------------------------
; Uninstaller
;--------------------------------------------------------------------
Section "Uninstall"
  Delete "$INSTDIR\inject.dll"
  Delete "$INSTDIR\sockcap.exe"
  Delete "$INSTDIR\sockcap_gui.exe"
  Delete "$INSTDIR\sc_forward.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\sockcap.conf.example"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\uninstall.exe"
  ; Leave a user-edited sockcap.conf in place unless it is unchanged.
  Delete "$INSTDIR\sockcap.conf"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${APPNAME}\SockCap.lnk"
  Delete "$SMPROGRAMS\${APPNAME}\Edit configuration.lnk"
  Delete "$SMPROGRAMS\${APPNAME}\README.lnk"
  Delete "$SMPROGRAMS\${APPNAME}\Uninstall.lnk"
  RMDir  "$SMPROGRAMS\${APPNAME}"

  DeleteRegValue HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "SOCKCAP_CONFIG"
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000

  DeleteRegKey HKLM "${UNINSTKEY}"
  DeleteRegKey HKLM "Software\${APPNAME}"
SectionEnd
