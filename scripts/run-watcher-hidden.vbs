Option Explicit
Dim fso, shell, scriptsDir, rootDir, watcherScript, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
scriptsDir = fso.GetParentFolderName(WScript.ScriptFullName)
rootDir = fso.GetParentFolderName(scriptsDir)
watcherScript = fso.BuildPath(rootDir, "dist\watcher\geminiWatcher.js")
cmd = "node.exe """ & watcherScript & """"
shell.CurrentDirectory = rootDir
shell.Run cmd, 0, False
