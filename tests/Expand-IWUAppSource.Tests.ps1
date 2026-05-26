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

Describe 'Expand-IWUAppSource' {
    Context 'Function exists' {
        It 'Should exist as a function' {
            Get-Command -Name 'Expand-IWUAppSource' -CommandType Function | Should -Not -BeNullOrEmpty
        }

        It 'Should have CmdletBinding attribute' {
            $func = Get-Command -Name 'Expand-IWUAppSource'
            $func.ScriptBlock.Attributes | Where-Object { $_.TypeId.Name -eq 'CmdletBindingAttribute' } | Should -Not -BeNullOrEmpty
        }
    }

    Context 'Round-trip compression and expansion' {
        BeforeEach {
            $tempDir = New-TemporaryDirectory
            $sourceFolder = Join-Path $tempDir 'AppSource'
            $packagePath = Join-Path $tempDir 'test.intunewin'
            $extractFolder = Join-Path $tempDir 'extracted'
            $packagePath | Out-Null
            $extractFolder | Out-Null

            New-Item -ItemType Directory -Path $sourceFolder -Force | Out-Null
            Set-Content -Path (Join-Path $sourceFolder 'setup.exe') -Value 'MZ' -NoNewline
            Set-Content -Path (Join-Path $sourceFolder 'config.ini') -Value '[Settings]'
            Set-Content -Path (Join-Path $sourceFolder 'data.txt') -Value 'test data'
        }

        AfterEach {
            Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        It 'Should extract compressed package without errors' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $packagePath
            Expand-IWUAppSource -IntunewinPath $packagePath -DestinationFolder $extractFolder

            Test-Path $extractFolder | Should -Be $true
        }

        It 'Should create destination folder if it does not exist' {
            $newExtractFolder = Join-Path $tempDir 'newExtracted'
            Test-Path $newExtractFolder | Should -Be $false

            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $packagePath
            Expand-IWUAppSource -IntunewinPath $packagePath -DestinationFolder $newExtractFolder

            Test-Path $newExtractFolder | Should -Be $true
        }

        It 'Should extract all original source files' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $packagePath
            Expand-IWUAppSource -IntunewinPath $packagePath -DestinationFolder $extractFolder

            Test-Path (Join-Path $extractFolder 'setup.exe') | Should -Be $true
            Test-Path (Join-Path $extractFolder 'config.ini') | Should -Be $true
            Test-Path (Join-Path $extractFolder 'data.txt') | Should -Be $true
        }

        It 'Should restore original file content' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $packagePath
            Expand-IWUAppSource -IntunewinPath $packagePath -DestinationFolder $extractFolder

            $originalContent = Get-Content (Join-Path $sourceFolder 'config.ini') -Raw
            $extractedContent = Get-Content (Join-Path $extractFolder 'config.ini') -Raw

            $extractedContent | Should -Be $originalContent
        }

        It 'Should reject package with corrupted extraction data' {
            Compress-IWUAppSource -SourceFolder $sourceFolder -SetupFile 'setup.exe' -OutputPath $packagePath

            # Create a broken zip inside the package by replacing the encrypted content with garbage
            $extractDir = Join-Path $tempDir 'repackage'
            [System.IO.Compression.ZipFile]::ExtractToDirectory($packagePath, $extractDir, $true)

            # Write garbage to the encrypted package file
            $encryptedPath = Join-Path $extractDir 'Contents\IntunePackage.intunewin'
            [System.IO.File]::WriteAllBytes($encryptedPath, [byte[]]@(0, 0, 0, 0, 0, 0, 0, 0))

            # Repack as zip
            $brokenPackagePath = Join-Path $tempDir 'broken.intunewin'
            [System.IO.Compression.ZipFile]::CreateFromDirectory($extractDir, $brokenPackagePath)

            { Expand-IWUAppSource -IntunewinPath $brokenPackagePath -DestinationFolder (Join-Path $tempDir 'broken_extracted') } | Should -Throw
        }
    }
}
