function New-xml_DetectionXml {
    <#
    .SYNOPSIS
    Creates a Detection.xml file with the specified application information and encryption metadata.

    .DESCRIPTION
    This function generates a Detection.xml file that contains metadata about the application package, including encryption details
    required for Microsoft Intune to process the .intunewin package correctly.

    .PARAMETER Name
    The name of the application, typically derived from the source folder name.

    .PARAMETER SetupFile
    The name of the installer file within the source folder (e.g., setup.exe).

    .PARAMETER UnencryptedContentSize
    The size of the unencrypted content in bytes.

    .PARAMETER EncryptionKey
    The Base64-encoded AES encryption key used to encrypt the package.

    .PARAMETER MacKey
    The Base64-encoded HMAC key used for integrity verification.

    .PARAMETER InitializationVector
    The Base64-encoded initialization vector (IV) used for AES encryption.

    .PARAMETER Mac
    The Base64-encoded HMAC value computed over the encrypted package.

    .PARAMETER FileDigest
    The SHA256 digest of the unencrypted package file, used for integrity verification.

    .PARAMETER DestinationFolder
    The folder where the Detection.xml file should be saved.

    .EXAMPLE
    $paramNewDetectionXml = @{
        Name                   = "MyApp"
        SetupFile              = "setup.exe"
        UnencryptedContentSize = 12345678
        EncryptionKey          = "Base64EncodedEncryptionKey=="
        MacKey                 = "Base64EncodedMacKey=="
        InitializationVector   = "Base64EncodedIV=="
        Mac                    = "Base64EncodedMac=="
        FileDigest             = "Base64EncodedFileDigest=="
        DestinationFolder      = "C:\Path\To"
    }
    New-xml_DetectionXml @paramNewDetectionXml
    Creates a Detection.xml file at the specified path with the provided application and encryption metadata.

    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateScript({ [System.Web.HttpUtility]::HtmlEncode($_) -eq $_ })]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$SetupFile,

        [Parameter(Mandatory = $true)]
        [long]$UnencryptedContentSize,

        [Parameter(Mandatory = $true)]
        [string]$EncryptionKey,

        [Parameter(Mandatory = $true)]
        [string]$MacKey,

        [Parameter(Mandatory = $true)]
        [string]$InitializationVector,

        [Parameter(Mandatory = $true)]
        [string]$Mac,

        [Parameter(Mandatory = $true)]
        [string]$FileDigest,

        [Parameter(Mandatory = $true)]
        [string]$DestinationFolder
    )

    begin {

    }

    process {
        $xml = [xml]::new()
        $xmlDeclaration = $xml.CreateXmlDeclaration("1.0", "utf-8", $null)
        $xml.AppendChild($xmlDeclaration) | Out-Null

        $root = $xml.CreateElement("ApplicationInfo")
        $root.SetAttribute("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
        $root.SetAttribute("xmlns:xsd", "http://www.w3.org/2001/XMLSchema")
        $root.SetAttribute("ToolVersion", "1.8.4.0")
        $xml.AppendChild($root) | Out-Null

        $root.AppendChild($xml.CreateElement("Name")) | Out-Null
        $root.AppendChild($xml.CreateElement("SetupFile")) | Out-Null
        $root.AppendChild($xml.CreateElement("UnencryptedContentSize")) | Out-Null

        $encryptionInfo = $xml.CreateElement("EncryptionInfo")
        $encryptionInfo.AppendChild($xml.CreateElement("EncryptionKey")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("MacKey")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("InitializationVector")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("Mac")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("ProfileIdentifier")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("FileDigest")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("FileDigestAlgorithm")) | Out-Null

        $root.AppendChild($encryptionInfo) | Out-Null

        $xml.ApplicationInfo.Name = $Name
        $xml.ApplicationInfo.SetupFile = $SetupFile
        $xml.ApplicationInfo.UnencryptedContentSize = $UnencryptedContentSize
        $xml.ApplicationInfo.EncryptionInfo.EncryptionKey = $EncryptionKey
        $xml.ApplicationInfo.EncryptionInfo.MacKey = $MacKey
        $xml.ApplicationInfo.EncryptionInfo.InitializationVector = $InitializationVector
        $xml.ApplicationInfo.EncryptionInfo.Mac = $Mac
        $xml.ApplicationInfo.EncryptionInfo.ProfileIdentifier = 'ProfileVersion1'
        $xml.ApplicationInfo.EncryptionInfo.FileDigest = $FileDigest
        $xml.ApplicationInfo.EncryptionInfo.FileDigestAlgorithm = 'SHA256'

        $xml.Save("$DestinationFolder\Detection.xml")
    }

    end {

    }
}
