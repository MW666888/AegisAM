rule EICAR_Test_File
{
    meta:
        description = "Standard EICAR anti-malware test string"
        confidence = 1
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}

rule Suspicious_PowerShell_Download
{
    meta:
        description = "PowerShell download-and-execute indicators"
        confidence = "0.65"
    strings:
        $a = "DownloadString(" ascii nocase
        $b = "Invoke-Expression" ascii nocase
        $c = "FromBase64String" ascii nocase
    condition:
        2 of them
}

