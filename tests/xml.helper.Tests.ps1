BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\src'
    Import-Module (Join-Path $modulePath 'IntuneWinUtility.psm1') -Force
    
    # Dot-source private functions for testing
    . (Join-Path $modulePath 'private\xml.helper.ps1')
    
    function New-TemporaryDirectory {
        $temp = [System.IO.Path]::GetTempPath()
        $name = [System.IO.Path]::GetRandomFileName()
        $path = Join-Path $temp $name
        New-Item -ItemType Directory -Path $path -Force | Out-Null
        return (Get-Item $path)
    }
}

Describe 'New-xml_DetectionXml' {
    Context 'Creating valid Detection.xml' {
        BeforeEach {
            $outputPath = [System.IO.Path]::GetTempPath()
            $params = @{
                Name                   = 'MyApplication'
                SetupFile              = 'setup.exe'
                UnencryptedContentSize = 1234567
                EncryptionKey          = [Convert]::ToBase64String([byte[]]@(1..32))
                MacKey                 = [Convert]::ToBase64String([byte[]]@(1..32))
                InitializationVector   = [Convert]::ToBase64String([byte[]]@(1..16))
                Mac                    = [Convert]::ToBase64String([byte[]]@(1..32))
                FileDigest             = [Convert]::ToBase64String([byte[]]@(1..32))
                DestinationFolder      = $outputPath
            }
        }

        AfterEach {
            Remove-Item "$outputPath\Detection.xml" -Force -ErrorAction SilentlyContinue
        }

        It 'Should create XML file at specified path' {
            New-xml_DetectionXml @params
            
            Test-Path "$outputPath\Detection.xml" | Should -Be $true
        }

        It 'Should create valid XML document' {
            New-xml_DetectionXml @params
            
            { [xml](Get-Content "$outputPath\Detection.xml") } | Should -Not -Throw
        }

        It 'Should have correct root element' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.DocumentElement.Name | Should -Be $params.Name
        }

        It 'Should contain XML declaration' {
            New-xml_DetectionXml @params
            
            $content = Get-Content "$outputPath\Detection.xml" -Raw
            $content | Should -Match '^\s*<\?xml\s+version="1\.0"'
        }

        It 'Should have correct schema namespaces' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"

            $xml.ApplicationInfo.Attributes.Name | Should -Contain 'xmlns:xsi'
            $xml.ApplicationInfo.Attributes.Name | Should -Contain 'xmlns:xsd'
            $xml.ApplicationInfo.GetAttribute('xmlns:xsi') | Should -Be 'http://www.w3.org/2001/XMLSchema-instance'
            $xml.ApplicationInfo.GetAttribute('xmlns:xsd') | Should -Be 'http://www.w3.org/2001/XMLSchema'
        }

        It 'Should have correct tool version' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.GetAttribute('ToolVersion') | Should -Be '1.8.4.0'
        }

        It 'Should populate Name element' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.Name | Should -Be 'MyApplication'
        }

        It 'Should populate SetupFile element' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.SetupFile | Should -Be 'setup.exe'
        }

        It 'Should populate UnencryptedContentSize element' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.UnencryptedContentSize | Should -Be '1234567'
        }

        It 'Should populate encryption info elements' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.EncryptionInfo.EncryptionKey | Should -Not -BeNullOrEmpty
            $xml.ApplicationInfo.EncryptionInfo.MacKey | Should -Not -BeNullOrEmpty
            $xml.ApplicationInfo.EncryptionInfo.InitializationVector | Should -Not -BeNullOrEmpty
            $xml.ApplicationInfo.EncryptionInfo.Mac | Should -Not -BeNullOrEmpty
        }

        It 'Should have ProfileIdentifier as ProfileVersion1' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.EncryptionInfo.ProfileIdentifier | Should -Be 'ProfileVersion1'
        }

        It 'Should populate FileDigest element' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.EncryptionInfo.FileDigest | Should -Not -BeNullOrEmpty
        }

        It 'Should set FileDigestAlgorithm to SHA256' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.EncryptionInfo.FileDigestAlgorithm | Should -Be 'SHA256'
        }

        It 'Should preserve all parameter values in XML' {
            New-xml_DetectionXml @params
            
            [xml]$xml = Get-Content "$outputPath\Detection.xml"
            $xml.ApplicationInfo.Name | Should -Be $params.Name
            $xml.ApplicationInfo.SetupFile | Should -Be $params.SetupFile
            $xml.ApplicationInfo.UnencryptedContentSize | Should -Be $params.UnencryptedContentSize.ToString()
            $xml.ApplicationInfo.EncryptionInfo.EncryptionKey | Should -Be $params.EncryptionKey
            $xml.ApplicationInfo.EncryptionInfo.MacKey | Should -Be $params.MacKey
            $xml.ApplicationInfo.EncryptionInfo.InitializationVector | Should -Be $params.InitializationVector
            $xml.ApplicationInfo.EncryptionInfo.Mac | Should -Be $params.Mac
            $xml.ApplicationInfo.EncryptionInfo.FileDigest | Should -Be $params.FileDigest
        }
    }

    Context 'Parameter validation - Name' {
        BeforeEach {
            $outputPath = [System.IO.Path]::GetTempPath()
        }

        AfterEach {
            Remove-Item "$outputPath\Detection.xml" -Force -ErrorAction SilentlyContinue
        }

        It 'Should accept HTML-safe application name' {
            $params = @{
                Name                   = 'SafeApp'
                SetupFile              = 'setup.exe'
                UnencryptedContentSize = 100
                EncryptionKey          = [Convert]::ToBase64String([byte[]]@(1..32))
                MacKey                 = [Convert]::ToBase64String([byte[]]@(1..32))
                InitializationVector   = [Convert]::ToBase64String([byte[]]@(1..16))
                Mac                    = [Convert]::ToBase64String([byte[]]@(1..32))
                FileDigest             = [Convert]::ToBase64String([byte[]]@(1..32))
                DestinationFolder      = $outputPath
            }
            
            { New-xml_DetectionXml @params } | Should -Not -Throw
        }

        It 'Should reject name with unencoded HTML characters' {
            $params = @{
                Name                   = 'App<Script>'
                SetupFile              = 'setup.exe'
                UnencryptedContentSize = 100
                EncryptionKey          = [Convert]::ToBase64String([byte[]]@(1..32))
                MacKey                 = [Convert]::ToBase64String([byte[]]@(1..32))
                InitializationVector   = [Convert]::ToBase64String([byte[]]@(1..16))
                Mac                    = [Convert]::ToBase64String([byte[]]@(1..32))
                FileDigest             = [Convert]::ToBase64String([byte[]]@(1..32))
                DestinationFolder      = $outputPath
            }
            
            { New-xml_DetectionXml @params } | Should -Throw
        }
    }

    Context 'Parameter validation - Required fields' {
        BeforeEach {
            $outputPath = [System.IO.Path]::GetTempPath()
            $validParams = @{
                Name                   = 'App'
                SetupFile              = 'setup.exe'
                UnencryptedContentSize = 100
                EncryptionKey          = 'key'
                MacKey                 = 'key'
                InitializationVector   = 'iv'
                Mac                    = 'mac'
                FileDigest             = 'digest'
                DestinationFolder      = $outputPath
            }
        }

        AfterEach {
            Remove-Item "$outputPath\Detection.xml" -Force -ErrorAction SilentlyContinue
        }

        It 'Should require Name parameter' {
            $params = $validParams.Clone()
            $params.Remove('Name')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require SetupFile parameter' {
            $params = $validParams.Clone()
            $params.Remove('SetupFile')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require UnencryptedContentSize parameter' {
            $params = $validParams.Clone()
            $params.Remove('UnencryptedContentSize')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require EncryptionKey parameter' {
            $params = $validParams.Clone()
            $params.Remove('EncryptionKey')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require MacKey parameter' {
            $params = $validParams.Clone()
            $params.Remove('MacKey')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require InitializationVector parameter' {
            $params = $validParams.Clone()
            $params.Remove('InitializationVector')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require Mac parameter' {
            $params = $validParams.Clone()
            $params.Remove('Mac')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require FileDigest parameter' {
            $params = $validParams.Clone()
            $params.Remove('FileDigest')
            { New-xml_DetectionXml @params } | Should -Throw
        }

        It 'Should require DestinationFolder parameter' {
            $params = $validParams.Clone()
            $params.Remove('DestinationFolder')
            { New-xml_DetectionXml @params } | Should -Throw
        }
    }

    Context 'Special characters in SetupFile' {
        BeforeEach {
            $outputPath = [System.IO.Path]::GetTempPath()
            $baseParams = @{
                Name                   = 'TestApp'
                UnencryptedContentSize = 100
                EncryptionKey          = [Convert]::ToBase64String([byte[]]@(1..32))
                MacKey                 = [Convert]::ToBase64String([byte[]]@(1..32))
                InitializationVector   = [Convert]::ToBase64String([byte[]]@(1..16))
                Mac                    = [Convert]::ToBase64String([byte[]]@(1..32))
                FileDigest             = [Convert]::ToBase64String([byte[]]@(1..32))
                DestinationFolder      = $outputPath
            }
        }

        AfterEach {
            Remove-Item "$outputPath\Detection.xml" -Force -ErrorAction SilentlyContinue
        }

        It 'Should accept setup file with .exe extension' {
            $params = $baseParams + @{ SetupFile = 'setup.exe' }
            { New-xml_DetectionXml @params } | Should -Not -Throw
        }

        It 'Should accept setup file with path' {
            $params = $baseParams + @{ SetupFile = 'subfolder\setup.exe' }
            { New-xml_DetectionXml @params } | Should -Not -Throw
        }

        It 'Should accept setup file with spaces' {
            $params = $baseParams + @{ SetupFile = 'My Setup File.exe' }
            { New-xml_DetectionXml @params } | Should -Not -Throw
        }
    }
}
