function Compress-IWUAppSource {
    <#
    .SYNOPSIS
    Compresses a folder of application source files into the .intunewin format for Microsoft Intune.

    .DESCRIPTION
    This function takes a source folder containing application installation files, compresses it into a specific encrypted

    .PARAMETER SourceFolder
    The path to the folder containing the application source files. This should include the installer and any supporting files.

    .PARAMETER SetupFile
    The name of the installer file within the source folder (e.g., setup.exe). This is used by Intune to identify the main executable for installation.

    .PARAMETER OutputPath
    The full path where the resulting .intunewin file should be saved.

    .EXAMPLE
    Compress-IWUAppSource -SourceFolder "C:\MyAppSource" -SetupFile "setup.exe" -OutputPath "C:\MyApp.intunewin"
    Compresses the contents of C:\MyAppSource into C:\MyApp.intunewin, using setup.exe as the installer reference.

    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceFolder,

        [Parameter(Mandatory = $true)]
        [string]$SetupFile,

        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )

    begin {
        # Setup temporary workspace
        $tempRoot = Join-Path $env:TEMP ([Guid]::NewGuid().ToString())
        $stagingPath = Join-Path $tempRoot "IntuneWinPackage"
        $contentsPath = Join-Path $stagingPath "Contents"
        $metadataPath = Join-Path $stagingPath "Metadata"
        New-Item -ItemType 'Directory' -Path $contentsPath, $metadataPath -Force | Out-Null
    }

    process {
        $innerZipPath = Join-Path $tempRoot "IntunePackage.zip"
        $encryptedPackagePath = Join-Path $contentsPath "IntunePackage.intunewin"

        # Compressing source folder...
        [System.IO.Compression.ZipFile]::CreateFromDirectory($SourceFolder, $innerZipPath)

        # Get file metadata
        $unencryptedFileInfo = Get-Item -Path $innerZipPath
        $unencryptedSize = $unencryptedFileInfo.Length

        $aes = New-crypto_AesObject
        $hmacKey = New-crypto_RandomByteArray -Length 32

        $paramProtectZipPackage = @{
            ZipPath    = $innerZipPath
            AesObject  = $aes
            HmacKey    = $hmacKey
            OutputPath = $encryptedPackagePath
        }
        $computedMac = Protect-crypto_ZipPackage @paramProtectZipPackage

        $paramNewDetectionXml = @{
            Name                   = [System.Web.HttpUtility]::HtmlEncode((Get-Item -Path $SourceFolder).Name)
            SetupFile              = $SetupFile
            UnencryptedContentSize = $unencryptedSize
            EncryptionKey          = [Convert]::ToBase64String($aes.Key)
            MacKey                 = [Convert]::ToBase64String($hmacKey)
            InitializationVector   = [Convert]::ToBase64String($aes.IV)
            Mac                    = [Convert]::ToBase64String($computedMac)
            FileDigest             = Get-crypto_FileDigest -FilePath $innerZipPath
            OutputFilePath         = Join-Path $metadataPath "Detection.xml"
        }
        New-xml_DetectionXml @paramNewDetectionXml

        [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingPath, $OutputPath)
    }

    clean {
        Remove-Item $tempRoot -Recurse -Force -ErrorAction 'SilentlyContinue'
    }
}
