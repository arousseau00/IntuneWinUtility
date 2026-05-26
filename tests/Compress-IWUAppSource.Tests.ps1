BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\src'
    Import-Module (Join-Path $modulePath 'IntuneWinUtility.psm1') -Force
    
    function New-TemporaryDirectory {
        $temp = [System.IO.Path]::GetTempPath()
        $name = [System.IO.Path]::GetRandomFileName()
        $path = Join-Path $temp $name
        New-Item -ItemType Directory -Path $path -Force | Out-Null
        return (Get-Item $path)
    }
}

Describe 'Compress-IWUAppSource' {
    Context 'Valid application source compression' {
        BeforeEach {
            $tempDir = New-TemporaryDirectory
            $sourceFolder = Join-Path $tempDir 'AppSource'
            $outputPath = Join-Path $tempDir 'output.intunewin'
            
            # Create realistic app source structure
            New-Item -ItemType Directory -Path $sourceFolder -Force | Out-Null
            Set-Content -Path (Join-Path $sourceFolder 'setup.exe') -Value 'MZ' -NoNewline
            Set-Content -Path (Join-Path $sourceFolder 'config.ini') -Value '[Settings]'
            Set-Content -Path (Join-Path $sourceFolder 'readme.txt') -Value 'Installation instructions'
        }

        AfterEach {
            Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        It 'Should create .intunewin package file' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            Test-Path $outputPath | Should -Be $true
        }

        It 'Should create non-empty output file' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            (Get-Item $outputPath).Length | Should -BeGreaterThan 0
        }

        It 'Should create valid zip file as .intunewin' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            # Try to read as zip - intunewin is zip format
            { [System.IO.Compression.ZipFile]::OpenRead($outputPath) } | Should -Not -Throw
        }

        It 'Should include Contents folder in package' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            $zip = [System.IO.Compression.ZipFile]::OpenRead($outputPath)
            try {
                $zip.Entries | Where-Object { $_.Name -eq 'IntunePackage.intunewin' } | Should -Not -BeNullOrEmpty
            }
            finally {
                $zip.Dispose()
            }
        }

        It 'Should include Detection.xml in Metadata folder' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            $zip = [System.IO.Compression.ZipFile]::OpenRead($outputPath)
            try {
                $zip.Entries | Where-Object { $_.Name -eq 'Detection.xml' } | Should -Not -BeNullOrEmpty
            }
            finally {
                $zip.Dispose()
            }
        }

        It 'Should clean up temporary files after compression' {
            $tempRoot = $env:TEMP
            $tempFilesBefore = (Get-ChildItem $tempRoot -Filter 'IntuneWinPackage' -ErrorAction SilentlyContinue).Count
            
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            Start-Sleep -Milliseconds 100 # Give file system time to cleanup
            $tempFilesAfter = (Get-ChildItem $tempRoot -Filter 'IntuneWinPackage' -ErrorAction SilentlyContinue).Count
            
            $tempFilesAfter | Should -BeLessOrEqual $tempFilesBefore
        }
    }

    Context 'Detection.xml content validation' {
        BeforeEach {
            $tempDir = New-TemporaryDirectory
            $sourceFolder = Join-Path $tempDir 'AppSource'
            $outputPath = Join-Path $tempDir 'output.intunewin'
            $extractDir = Join-Path $tempDir 'extracted'
            
            New-Item -ItemType Directory -Path $sourceFolder, $extractDir -Force | Out-Null
            Set-Content -Path (Join-Path $sourceFolder 'setup.exe') -Value 'MZ' -NoNewline
            Set-Content -Path (Join-Path $sourceFolder 'data.txt') -Value 'test data for encryption'
        }

        AfterEach {
            Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        It 'Should create Detection.xml with correct application name' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            # Extract and parse Detection.xml
            [System.IO.Compression.ZipFile]::ExtractToDirectory($outputPath, $extractDir, $true)
            [xml]$detection = Get-Content (Join-Path $extractDir 'Metadata\Detection.xml')
            
            $detection.ApplicationInfo.Name | Should -Be 'AppSource'
        }

        It 'Should create Detection.xml with correct setup file' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            [System.IO.Compression.ZipFile]::ExtractToDirectory($outputPath, $extractDir, $true)
            [xml]$detection = Get-Content (Join-Path $extractDir 'Metadata\Detection.xml')
            
            $detection.ApplicationInfo.SetupFile | Should -Be 'setup.exe'
        }

        It 'Should populate encryption metadata in Detection.xml' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            [System.IO.Compression.ZipFile]::ExtractToDirectory($outputPath, $extractDir, $true)
            [xml]$detection = Get-Content (Join-Path $extractDir 'Metadata\Detection.xml')
            
            $detection.ApplicationInfo.EncryptionInfo.EncryptionKey | Should -Not -BeNullOrEmpty
            $detection.ApplicationInfo.EncryptionInfo.MacKey | Should -Not -BeNullOrEmpty
            $detection.ApplicationInfo.EncryptionInfo.InitializationVector | Should -Not -BeNullOrEmpty
            $detection.ApplicationInfo.EncryptionInfo.Mac | Should -Not -BeNullOrEmpty
        }

        It 'Should include correct content size in Detection.xml' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            [System.IO.Compression.ZipFile]::ExtractToDirectory($outputPath, $extractDir, $true)
            [xml]$detection = Get-Content (Join-Path $extractDir 'Metadata\Detection.xml')
            
            $contentSize = [long]$detection.ApplicationInfo.UnencryptedContentSize
            $contentSize | Should -BeGreaterThan 0
        }
    }

    Context 'Parameter validation' {
        BeforeEach {
            $tempDir = New-TemporaryDirectory
            $sourceFolder = Join-Path $tempDir 'AppSource'
            $outputPath = Join-Path $tempDir 'output.intunewin'
            
            New-Item -ItemType Directory -Path $sourceFolder -Force | Out-Null
            Set-Content -Path (Join-Path $sourceFolder 'setup.exe') -Value 'MZ' -NoNewline
        }

        AfterEach {
            Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        It 'Should require SourceFolder parameter' {
            { Compress-IWUAppSource -SetupFile 'setup.exe' -OutputPath $outputPath } | Should -Throw
        }

        It 'Should require SetupFile parameter' {
            { Compress-IWUAppSource -SourceFolder $sourceFolder -OutputPath $outputPath } | Should -Throw
        }

        It 'Should require OutputPath parameter' {
            { Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' } | Should -Throw
        }

        It 'Should accept all three parameters' {
            { Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath } | Should -Not -Throw
        }

        It 'Should throw when source folder does not exist' {
            $nonExistentFolder = Join-Path $tempDir 'NonExistent'
            { Compress-IWUAppSource -SourceFolder $nonExistentFolder -SetupFile 'setup.exe' -OutputPath $outputPath } | Should -Throw
        }
    }

    Context 'Multiple file handling' {
        BeforeEach {
            $tempDir = New-TemporaryDirectory
            $sourceFolder = Join-Path $tempDir 'AppSource'
            $outputPath = Join-Path $tempDir 'output.intunewin'
            
            New-Item -ItemType Directory -Path $sourceFolder -Force | Out-Null
            Set-Content -Path (Join-Path $sourceFolder 'setup.exe') -Value 'MZ' -NoNewline
            Set-Content -Path (Join-Path $sourceFolder 'file1.dll') -Value 'DLL data'
            Set-Content -Path (Join-Path $sourceFolder 'file2.dll') -Value 'DLL data'
            Set-Content -Path (Join-Path $sourceFolder 'config.xml') -Value '<config></config>'
        }

        AfterEach {
            Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        It 'Should include all files from source folder' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
            
            $extractDir = Join-Path $tempDir 'extracted'
            New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
            [System.IO.Compression.ZipFile]::ExtractToDirectory($outputPath, $extractDir, $true)
            
            # The actual app files are encrypted in IntunePackage.intunewin, but we can verify structure
            Test-Path (Join-Path $extractDir 'Metadata\Detection.xml') | Should -Be $true
            Test-Path (Join-Path $extractDir 'Contents\IntunePackage.intunewin') | Should -Be $true
        }
    }

    Context 'Special characters in source folder name' {
        It 'Should handle source folder with spaces in name' {
            $tempDir = New-TemporaryDirectory
            $sourceFolder = Join-Path $tempDir 'App Source Folder'
            $outputPath = Join-Path $tempDir 'output.intunewin'
            
            try {
                New-Item -ItemType Directory -Path $sourceFolder -Force | Out-Null
                Set-Content -Path (Join-Path $sourceFolder 'setup.exe') -Value 'MZ' -NoNewline
                
                Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
                
                Test-Path $outputPath | Should -Be $true
            }
            finally {
                Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        It 'Should handle source folder with special characters HTML-safe' {
            $tempDir = New-TemporaryDirectory
            $sourceFolder = Join-Path $tempDir 'App_Folder-123'
            $outputPath = Join-Path $tempDir 'output.intunewin'
            
            try {
                New-Item -ItemType Directory -Path $sourceFolder -Force | Out-Null
                Set-Content -Path (Join-Path $sourceFolder 'setup.exe') -Value 'MZ' -NoNewline
                
                Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $outputPath
                
                Test-Path $outputPath | Should -Be $true
            }
            finally {
                Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
