// Constant helper only. Native argv goes through a pipe, never PowerShell source interpolation.
export const windowsJobScript = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class AxbridgeJob {
 [StructLayout(LayoutKind.Sequential)] struct STARTUPINFO { public int cb; public IntPtr reserved,desktop,title; public int x,y,xs,ys,xc,yc,fill,flags; public short show,reserved2; public IntPtr reserved3,input,output,error; }
 [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO startup; public IntPtr attributes; }
 [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr process,thread; public uint pid,tid; }
 [StructLayout(LayoutKind.Sequential)] struct BASIC { public long processTime,jobTime; public uint flags; public UIntPtr min,max; public uint active; public UIntPtr affinity; public uint priority,scheduling; }
 [StructLayout(LayoutKind.Sequential)] struct IO { public ulong a,b,c,d,e,f; }
 [StructLayout(LayoutKind.Sequential)] struct EXTENDED { public BASIC basic; public IO io; public UIntPtr processMemory,jobMemory,peakProcess,peakJob; }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attr,string name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int kind,ref EXTENDED info,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string app,StringBuilder command,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref STARTUPINFOEX si,out PROCESS_INFORMATION pi);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,IntPtr size,IntPtr previous,IntPtr returned);
 [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
 [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr thread);
 [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
 [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 public static int Run(string executable,string command) {
  IntPtr job=CreateJobObject(IntPtr.Zero,null);
  if(job==IntPtr.Zero) throw new Exception("Job creation failed");
  PROCESS_INFORMATION pi=new PROCESS_INFORMATION();
  IntPtr attributes=IntPtr.Zero, jobValue=IntPtr.Zero; bool initialized=false;
  try {
   EXTENDED info=new EXTENDED(); info.basic.flags=0x2000;
   if(!SetInformationJobObject(job,9,ref info,(uint)Marshal.SizeOf(info))) throw new Exception("Job policy failed");
   IntPtr size=IntPtr.Zero;
   InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
   attributes=Marshal.AllocHGlobal(size);
   if(!InitializeProcThreadAttributeList(attributes,1,0,ref size)) throw new Exception("Job attribute initialization failed");
   initialized=true; jobValue=Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(jobValue,job);
   if(!UpdateProcThreadAttribute(attributes,0,new IntPtr(0x2000d),jobValue,new IntPtr(IntPtr.Size),IntPtr.Zero,IntPtr.Zero)) throw new Exception("Job assignment policy failed");
   STARTUPINFOEX si=new STARTUPINFOEX(); si.startup.cb=Marshal.SizeOf(si); si.attributes=attributes;
   if(!CreateProcess(executable,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,false,0x08080004,IntPtr.Zero,null,ref si,out pi)) throw new Exception("Native creation failed");
   if(ResumeThread(pi.thread)==0xffffffff) throw new Exception("Native resume failed");
   Console.WriteLine("owned"); Console.Out.Flush();
   var input=System.Threading.Tasks.Task.Factory.StartNew(()=>Console.ReadLine());
   while(WaitForSingleObject(pi.process,25)==258) { if(input.IsCompleted) return 0; }
   uint code; if(!GetExitCodeProcess(pi.process,out code)) return 1; return (int)code;
  } finally {
   CloseHandle(job);
   bool exited=true;
   if(pi.process!=IntPtr.Zero) { exited=WaitForSingleObject(pi.process,5000)==0; CloseHandle(pi.process); }
   if(pi.thread!=IntPtr.Zero) CloseHandle(pi.thread);
   if(initialized) DeleteProcThreadAttributeList(attributes);
   if(attributes!=IntPtr.Zero) Marshal.FreeHGlobal(attributes);
   if(jobValue!=IntPtr.Zero) Marshal.FreeHGlobal(jobValue);
   if(!exited) throw new Exception("Native cleanup unconfirmed");
  }
 }
}
'@
$request = [Console]::ReadLine() | ConvertFrom-Json
$code = [AxbridgeJob]::Run($request.executable, $request.command)
foreach ($path in $request.artifacts) {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
}
exit $code
`;

export function windowsCommand(args: readonly string[]): string {
  return args.map(arg => '"' + arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/g, '$1$1') + '"').join(' ');
}
