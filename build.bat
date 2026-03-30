@echo off
call "D:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
msbuild VehHook.sln /m /p:Configuration=Release /p:Platform=x64 /fl /flp:logfile=build.log;verbosity=detailed /clp:ErrorsOnly;Summary
