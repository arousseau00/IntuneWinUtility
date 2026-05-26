BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\src'
    Import-Module (Join-Path $modulePath 'IntuneWinUtility.psm1') -Force
    
    # Dot-source private functions for testing
    . (Join-Path $modulePath 'private\crypto.helper.ps1')
    
    function New-TemporaryDirectory {
        $tempdir = [System.IO.Directory]::CreateDirectory(
            [System.IO.Path]::Combine(
                [System.IO.Path]::GetTempPath(),
                [System.IO.Path]::GetRandomFileName()
            )
        )
        return $tempdir.FullName
    }
}

Describe 'Get-crypto_FileDigest' {
    Context 'When file exists' {
        It 'Should return a base64-encoded SHA256 hash' {
            $tempFile = New-TemporaryFile
            Set-Content -Path $tempFile.FullName -Value 'test content' -NoNewline
            
            try {
                $result = Get-crypto_FileDigest -FilePath $tempFile.FullName
                
                $result | Should -Not -BeNullOrEmpty
                $result | Should -BeOfType [string]
                # Valid base64 string check
                $result -match '^[A-Za-z0-9+/]*={0,2}$' | Should -Be $true
            }
            finally {
                Remove-Item $tempFile.FullName -Force -ErrorAction SilentlyContinue
            }
        }

        It 'Should return consistent hash for same file content' {
            $tempFile = New-TemporaryFile
            Set-Content -Path $tempFile.FullName -Value 'consistent test content' -NoNewline
            
            try {
                $hash1 = Get-crypto_FileDigest -FilePath $tempFile.FullName
                $hash2 = Get-crypto_FileDigest -FilePath $tempFile.FullName
                
                $hash1 | Should -Be $hash2
            }
            finally {
                Remove-Item $tempFile.FullName -Force -ErrorAction SilentlyContinue
            }
        }

        It 'Should return different hash for different file content' {
            $tempFile1 = New-TemporaryFile
            $tempFile2 = New-TemporaryFile
            Set-Content -Path $tempFile1.FullName -Value 'content 1' -NoNewline
            Set-Content -Path $tempFile2.FullName -Value 'content 2' -NoNewline
            
            try {
                $hash1 = Get-crypto_FileDigest -FilePath $tempFile1.FullName
                $hash2 = Get-crypto_FileDigest -FilePath $tempFile2.FullName
                
                $hash1 | Should -Not -Be $hash2
            }
            finally {
                Remove-Item $tempFile1.FullName, $tempFile2.FullName -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'When file does not exist' {
        It 'Should throw validation error' {
            { Get-crypto_FileDigest -FilePath 'C:\NonExistent\File.txt' } | Should -Throw
        }
    }
}

Describe 'New-crypto_AesObject' {
    Context 'Default parameters' {
        It 'Should return an AES object with 256-bit key' {
            $aes = New-crypto_AesObject
            
            $aes | Should -Not -BeNullOrEmpty
            $aes.KeySize | Should -Be 256
        }

        It 'Should have valid key and IV generated' {
            $aes = New-crypto_AesObject
            
            $aes.Key | Should -Not -BeNullOrEmpty
            $aes.IV | Should -Not -BeNullOrEmpty
            $aes.Key.Length | Should -Be 32
            $aes.IV.Length | Should -Be 16
        }
    }

    Context 'Custom key size' {
        It 'Should accept 128-bit key size' {
            $aes = New-crypto_AesObject -KeySize 128
            
            $aes.KeySize | Should -Be 128
            $aes.Key.Length | Should -Be 16
        }

        It 'Should accept 192-bit key size' {
            $aes = New-crypto_AesObject -KeySize 192
            
            $aes.KeySize | Should -Be 192
            $aes.Key.Length | Should -Be 24
        }

        It 'Should accept 256-bit key size' {
            $aes = New-crypto_AesObject -KeySize 256
            
            $aes.KeySize | Should -Be 256
            $aes.Key.Length | Should -Be 32
        }
    }

    Context 'Invalid parameters' {
        It 'Should reject invalid key sizes' {
            { New-crypto_AesObject -KeySize 512 } | Should -Throw
        }
    }

    Context 'Each object is unique' {
        It 'Should generate different keys for each invocation' {
            $aes1 = New-crypto_AesObject
            $aes2 = New-crypto_AesObject
            
            [Convert]::ToBase64String($aes1.Key) | Should -Not -Be [Convert]::ToBase64String($aes2.Key)
            [Convert]::ToBase64String($aes1.IV) | Should -Not -Be [Convert]::ToBase64String($aes2.IV)
        }
    }
}

Describe 'New-crypto_RandomByteArray' {
    Context 'Valid length parameter' {
        It 'Should return array of specified length' {
            $length = 32
            $result = New-crypto_RandomByteArray -Length $length
            
            $result | Should -Not -BeNullOrEmpty
            $result.Length | Should -Be $length
        }

        It 'Should return different bytes on each call' {
            $bytes1 = New-crypto_RandomByteArray -Length 32
            $bytes2 = New-crypto_RandomByteArray -Length 32
            
            [Convert]::ToBase64String($bytes1) | Should -Not -Be [Convert]::ToBase64String($bytes2)
        }

        It 'Should handle small byte arrays' {
            $result = New-crypto_RandomByteArray -Length 1
            
            $result.Length | Should -Be 1
        }

        It 'Should handle large byte arrays' {
            $result = New-crypto_RandomByteArray -Length 1024
            
            $result.Length | Should -Be 1024
        }
    }

    Context 'Invalid parameters' {
        It 'Should accept zero length' {
            $result = New-crypto_RandomByteArray -Length 0
            
            $result.Length | Should -Be 0
        }
    }
}

Describe 'Protect-crypto_ZipPackage' {
    Context 'When valid parameters provided' {
        BeforeEach {
            $tempDir = New-TemporaryDirectory
            $contentDir = [System.IO.Directory]::CreateDirectory([System.IO.Path]::Combine($tempDir, 'content')).FullName
            $testContent = [System.IO.Path]::Combine($contentDir, 'test.txt')
            $sourceZip = [System.IO.Path]::Combine($tempDir, 'source.zip')
            $encryptedPackage = [System.IO.Path]::Combine($tempDir, 'encrypted.intunewin')
            
            [System.IO.File]::WriteAllText($testContent, 'test data')
            [System.IO.Compression.ZipFile]::CreateFromDirectory($contentDir, $sourceZip)
            
            $aes = New-crypto_AesObject
            $hmacKey = New-crypto_RandomByteArray -Length 32
        }

        AfterEach {
            # Close any open file handles
            [System.GC]::Collect()
            [System.GC]::WaitForPendingFinalizers()
            Start-Sleep -Milliseconds 50
            Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        It 'Should encrypt zip file and return MAC' {
            $mac = Protect-crypto_ZipPackage -ZipPath $sourceZip -AesObject $aes -HmacKey $hmacKey -OutputPath $encryptedPackage
            
            $mac | Should -Not -BeNullOrEmpty
            Test-Path $encryptedPackage | Should -Be $true
        }

        It 'Should create output file' {
            Protect-crypto_ZipPackage -ZipPath $sourceZip -AesObject $aes -HmacKey $hmacKey -OutputPath $encryptedPackage
            
            Test-Path $encryptedPackage | Should -Be $true
            (Get-Item $encryptedPackage).Length | Should -BeGreaterThan 0
        }
    }

    Context 'Parameter validation' {
        It 'Should reject non-existent zip file' {
            $aes = New-crypto_AesObject
            $hmacKey = New-crypto_RandomByteArray -Length 32
            
            { Protect-crypto_ZipPackage -ZipPath 'C:\NonExistent.zip' -AesObject $aes -HmacKey $hmacKey -OutputPath 'C:\output.intunewin' } | Should -Throw
        }
    }
}
