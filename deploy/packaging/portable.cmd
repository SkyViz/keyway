@echo off
rem Portable launcher: needs the .NET 10 runtime.
dotnet "%~dp0%~n0.dll" %*
