# Operation Night Shift - baseline / lab preparation (NOT part of the attack)
# Run ONCE as your setup admin account from an elevated PowerShell:
#   Set-ExecutionPolicy -Scope Process Bypass -Force
#   .\stage0_prep.ps1
# Creates:
#   1. it.contractor - the vendor maintenance account (local admin) that the story says already existed
#   2. C:\Users\Public\Documents\Finance\ - fake finance files (every value is invented)

$ErrorActionPreference = 'Stop'

# --- 1. Vendor maintenance account -------------------------------------------------------
if (-not (Get-LocalUser -Name 'it.contractor' -ErrorAction SilentlyContinue)) {
    $pw = Read-Host -AsSecureString 'Choose a password for it.contractor (you will log in with it)'
    New-LocalUser -Name 'it.contractor' -Password $pw -FullName 'ByteBridge IT (Vendor)' `
        -Description 'External IT vendor - monthly maintenance' -PasswordNeverExpires | Out-Null
    # S-1-5-32-544 = built-in Administrators group (works on any Windows language)
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'it.contractor'
    Write-Host '+ it.contractor created and added to Administrators'
} else {
    Write-Host '= it.contractor already exists'
}

# --- 2. Fake finance data ---------------------------------------------------------------
$fin = 'C:\Users\Public\Documents\Finance'
New-Item -ItemType Directory -Path $fin -Force | Out-Null

$first = 'Ahmed','Sara','Faisal','Noura','Khalid','Reem','Omar','Lama','Yousef','Huda','Majed','Dana'
$last  = 'Alharbi','Alqahtani','Alotaibi','Alshehri','Alzahrani','Alghamdi','Aldosari','Almutairi'
$dept  = 'Finance','Operations','Logistics','HR','IT','Sales'

$payroll = for ($i = 1; $i -le 40; $i++) {
    [pscustomobject]@{
        EmployeeID        = 'RF{0:D4}' -f (1000 + $i)
        Name              = '{0} {1}' -f (Get-Random $first), (Get-Random $last)
        Department        = Get-Random $dept
        MonthlySalarySAR  = (Get-Random -Minimum 9 -Maximum 45) * 1000
        IBAN_TestOnly     = 'SA00TEST{0:D16}' -f (Get-Random -Minimum 1000000 -Maximum 9999999)
    }
}
$payroll | Export-Csv -Path "$fin\Payroll_Q3_2026.csv" -NoTypeInformation -Encoding UTF8

$vendors = 'Najd Packaging','Gulf Tyres Co','Desert Fuel Supply','Red Sea Shipping','Al Noor Stationery','ByteBridge IT Services'
$payments = foreach ($v in $vendors) {
    [pscustomobject]@{
        Vendor        = $v
        InvoiceNo     = 'INV-2026-{0}' -f (Get-Random -Minimum 1000 -Maximum 9999)
        AmountSAR     = Get-Random -Minimum 5000 -Maximum 250000
        DueDate       = ([datetime]'2026-12-15').AddDays((Get-Random -Minimum -10 -Maximum 20)).ToString('yyyy-MM-dd')
        Account_Test  = 'SA00TEST{0:D16}' -f (Get-Random -Minimum 1000000 -Maximum 9999999)
    }
}
$payments | Export-Csv -Path "$fin\Vendor_Payments_Dec2026.csv" -NoTypeInformation -Encoding UTF8

$budget = foreach ($d in $dept) {
    [pscustomobject]@{
        Department  = $d
        Budget2026  = (Get-Random -Minimum 2 -Maximum 12) * 250000
        Draft2027   = (Get-Random -Minimum 2 -Maximum 14) * 250000
        Owner       = '{0} {1}' -f (Get-Random $first), (Get-Random $last)
    }
}
$budget | Export-Csv -Path "$fin\Budget_2027_DRAFT.csv" -NoTypeInformation -Encoding UTF8

Write-Host "+ Fake finance files written to $fin"
Get-ChildItem $fin | Format-Table Name, Length, LastWriteTime

Write-Host ''
Write-Host 'Next: sign in ONCE as it.contractor (creates its profile), sign out, then take the "pre-attack" snapshot.' -ForegroundColor Green
