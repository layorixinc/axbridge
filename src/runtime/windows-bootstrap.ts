import { windowsCommand, windowsJobScript } from './windows-job';

// Bun's normal Windows child job can terminate its direct children on parent death.
// The small bootstrap stays there; the lifetime-pipe guardian must survive it.
export const windowsBootstrapScript = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class AxbridgeBootstrap {
 [StructLayout(LayoutKind.Sequential)] struct STARTUPINFO { public int cb; public IntPtr reserved,desktop,title; public int x,y,xs,ys,xc,yc,fill,flags; public short show,reserved2; public IntPtr reserved3,input,output,error; }
 [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr process,thread; public uint pid,tid; }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string app,StringBuilder command,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref STARTUPINFO si,out PI pi);
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
 [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
 [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 public static int Run(string executable,string command) {
  STARTUPINFO si=new STARTUPINFO(); si.cb=Marshal.SizeOf(si); si.flags=0x100;
  si.input=GetStdHandle(-10); si.output=GetStdHandle(-11); si.error=GetStdHandle(-12);
  if(!SetHandleInformation(si.input,1,1) || !SetHandleInformation(si.output,1,1) || !SetHandleInformation(si.error,1,1)) throw new Exception("Guardian pipe inheritance failed");
  PI pi;
  // Fail closed when the containing job disallows breakaway. Never create an unowned fallback.
  if(!CreateProcess(executable,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,true,0x09000000,IntPtr.Zero,null,ref si,out pi)) throw new Exception("Guardian breakaway failed");
  try {
   if(WaitForSingleObject(pi.process,0xffffffff)!=0) throw new Exception("Guardian exit unconfirmed");
   uint code; if(!GetExitCodeProcess(pi.process,out code)) return 1; return (int)code;
  } finally { CloseHandle(pi.thread); CloseHandle(pi.process); }
 }
}
'@
$request = [Console]::ReadLine() | ConvertFrom-Json
$code = [AxbridgeBootstrap]::Run($request.executable, $request.command)
exit $code
`;
export function guardianPayload(powershell: string, request: { executable: string; command: string; artifacts: readonly string[] }): string {
  const data = Buffer.from(JSON.stringify(request), 'utf8').toString('base64');
  const source = windowsJobScript.replace('$request = [Console]::ReadLine() | ConvertFrom-Json',
    `$request = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${data}')) | ConvertFrom-Json`);
  const command = windowsCommand([powershell, '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(source, 'utf16le').toString('base64')]);
  if (command.length > 30_000) throw new Error('Native guardian command exceeds Windows bound');
  return JSON.stringify({ executable: powershell, command }) + '\n';
}
