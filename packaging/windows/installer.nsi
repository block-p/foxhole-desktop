Unicode true
RequestExecutionLevel user
Name "Foxray"
OutFile "${__FILEDIR__}\..\..\release\foxray-windows-x86_64-setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Foxray"
Icon "${__FILEDIR__}\foxray.ico"
UninstallIcon "${__FILEDIR__}\foxray.ico"
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section "Foxray"
    SetOutPath "$INSTDIR"
    File /oname=Foxray.exe "${__FILEDIR__}\..\..\target\release\foxhole-rs.exe"
    File /oname=foxray.ico "${__FILEDIR__}\foxray.ico"
    CreateDirectory "$SMPROGRAMS\Foxray"
    CreateShortcut "$SMPROGRAMS\Foxray\Foxray.lnk" "$INSTDIR\Foxray.exe" "" "$INSTDIR\foxray.ico"
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "DisplayName" "Foxray"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray" "DisplayIcon" "$INSTDIR\foxray.ico"
SectionEnd

Section "Uninstall"
    Delete "$SMPROGRAMS\Foxray\Foxray.lnk"
    RMDir "$SMPROGRAMS\Foxray"
    Delete "$INSTDIR\foxray.ico"
    Delete "$INSTDIR\Foxray.exe"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Foxray"
SectionEnd
