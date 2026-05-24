function New-xml_DetectionXml {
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
        [string]$OutputFilePath
    )

    begin {

    }

    process {
        $xml = [xml]::new()
        $xmlDeclaration = $xml.CreateXmlDeclaration("1.0", "utf-8", $null)
        $xml.AppendChild($xmlDeclaration) | Out-Null

        # Create root element with required namespaces and attributes.
        $root = $xml.CreateElement("ApplicationInfo")
        $root.SetAttribute("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
        $root.SetAttribute("xmlns:xsd", "http://www.w3.org/2001/XMLSchema")
        $root.SetAttribute("ToolVersion", "1.8.4.0")
        $xml.AppendChild($root) | Out-Null

        # Add child elements under root
        $root.AppendChild($xml.CreateElement("Name")) | Out-Null
        $root.AppendChild($xml.CreateElement("SetupFile")) | Out-Null
        $root.AppendChild($xml.CreateElement("UnencryptedContentSize")) | Out-Null

        # Add EncryptionInfo element with its children
        $encryptionInfo = $xml.CreateElement("EncryptionInfo")
        $encryptionInfo.AppendChild($xml.CreateElement("EncryptionKey")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("MacKey")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("InitializationVector")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("Mac")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("ProfileIdentifier")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("FileDigest")) | Out-Null
        $encryptionInfo.AppendChild($xml.CreateElement("FileDigestAlgorithm")) | Out-Null

        $root.AppendChild($encryptionInfo) | Out-Null

        # Populate XML with current property values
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

        # Save XML to file
        $xml.Save($OutputFilePath)
    }

    end {

    }
}
