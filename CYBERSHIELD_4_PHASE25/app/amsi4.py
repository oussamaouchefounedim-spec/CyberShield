import ctypes as ct


def amsi_scan(data):
    if not 0<len(data)<=1048576:raise ValueError()
    library=ct.WinDLL('amsi.dll',winmode=0x800)
    ptr=ct.c_void_p
    init,scan,end=library.AmsiInitialize,library.AmsiScanBuffer,library.AmsiUninitialize
    init.argtypes=[ct.c_wchar_p,ct.POINTER(ptr)]
    scan.argtypes=[ptr,ptr,ct.c_ulong,ct.c_wchar_p,ptr,ct.POINTER(ct.c_ulong)]
    end.argtypes=[ptr]
    end.restype=None
    handle=ptr()
    if init('CyberShieldD',ct.byref(handle))!=0 or not handle:raise OSError()
    try:
        value=ct.c_ulong()
        if scan(handle,data,len(data),'CyberShield-script',None,ct.byref(value))!=0:raise OSError()
        n=value.value
        return {'AMSI': n,'Detected': n>=32768,'Policy': 16384<=n<=20479}
    finally:end(handle)

