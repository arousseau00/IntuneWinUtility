using namespace System.Security.Cryptography

function Get-crypto_FileDigest {
    <#
    .SYNOPSIS
    Calculates the SHA256 digest of a file.

    .DESCRIPTION
    This function reads a file and computes its SHA256 hash, returning the result as a base64-encoded string.

    .PARAMETER FilePath
    The path to the file for which to calculate the digest.

    .EXAMPLE
    $digest = Get-crypto_FileDigest -FilePath "C:\example.txt"
    Calculates the SHA256 digest of the specified file.

    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateScript({ Test-Path $_ -PathType 'Leaf' })]
        [string]$FilePath
    )

    begin {
        Write-Debug -Message 'Entering Get-crypto_FileDigest function'
        Write-Verbose -Message "Calculating SHA256 digest for file: $FilePath"

    }

    process {
        Write-Verbose -Message "Reading file bytes for hashing"
        $bytes = [System.IO.File]::ReadAllBytes($FilePath)

        Write-Verbose -Message "Computing SHA256 hash"
        $hashBytes = [SHA256]::HashData($bytes)

        Write-Verbose -Message "Converting hash to base64 string"
        $fileDigest = [Convert]::ToBase64String($hashBytes)

        return $fileDigest
    }

    end {
        Write-Debug -Message 'Exiting Get-crypto_FileDigest function'
    }
}

function New-crypto_AesObject {
    <#
    .SYNOPSIS
    Creates a new AES encryption object with the specified key size.

    .DESCRIPTION
    This function initializes a new AES encryption object and generates a key and initialization vector (IV).

    .PARAMETER KeySize
    The size of the encryption key in bits. Valid values are 128, 192, or 256.
    The default is 256.

    .EXAMPLE
    $aes = New-crypto_AesObject
    Creates a new AES object with a 256-bit key.

    .EXAMPLE
    $aes = New-crypto_AesObject -KeySize 128
    Creates a new AES object with a 128-bit key.

    #>
    [CmdletBinding()]
    [OutputType([Aes])]
    param (
        [Parameter(Mandatory = $false)]
        [ValidateSet(128, 192, 256)]
        [int]$KeySize = 256
    )

    begin {
        Write-Debug -Message 'Entering New-crypto_AesObject function'
        Write-Verbose -Message "Creating AES object with key size: $KeySize bits"
    }

    process {
        Write-Verbose -Message 'Creating new AES object'
        $aes = [Aes]::Create()

        Write-Verbose -Message "Setting AES key size to $KeySize bits"
        $aes.KeySize = $KeySize

        return $aes
    }

    end {
        Write-Debug -Message 'Exiting New-crypto_AesObject function'
    }
}

function New-crypto_RandomByteArray {
    <#
    .SYNOPSIS
    Generates a random byte array of the specified length.

    .DESCRIPTION
    This function creates a new byte array filled with random data of the specified length.

    .PARAMETER Length
    The number of random bytes to generate.

    .EXAMPLE
    $randomBytes = New-crypto_RandomByteArray -Length 16
    Generates a 16-byte random array.

    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        [Parameter(Mandatory = $true)]
        [int]$Length
    )

    begin {
        Write-Debug -Message 'Entering New-crypto_RandomByteArray function'
    }

    process {
        Write-Verbose -Message "Generating $Length random bytes"
        $randomBytes = [RandomNumberGenerator]::GetBytes($Length)

        return $randomBytes
    }

    end {
        Write-Debug -Message 'Exiting New-crypto_RandomByteArray function'
    }
}

function Protect-crypto_ZipPackage {
    <#
    .SYNOPSIS
    Protects a zip package with encryption.

    .DESCRIPTION
    This function encrypts a zip package using AES encryption.

    .PARAMETER ZipPath
    The path to the zip file to be encrypted.

    .PARAMETER AesObject
    The AES object containing the encryption key and IV.

    .PARAMETER HmacKey
    The key used for HMAC authentication.

    .PARAMETER OutputPath
    The path where the encrypted zip file will be saved.

    .EXAMPLE
    Protect-crypto_ZipPackage -ZipPath "C:\example.zip" -OutputPath "C:\example_encrypted.zip"
    Encrypts the example.zip file and saves it as example_encrypted.zip.

    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateScript({ (Test-Path $_ -PathType 'Leaf') -and ($_ -match '\.zip$') })]
        [string]$ZipPath,

        [Parameter(Mandatory = $true)]
        [Aes]$AesObject,

        [Parameter(Mandatory = $true)]
        [byte[]]$HmacKey,

        [Parameter(Mandatory = $true)]
        [ValidateScript({ ($_ -match '\.intunewin$') })]
        [string]$OutputPath
    )

    begin {
        Write-Debug -Message 'Entering Protect-crypto_ZipPackage function'
        Write-Verbose -Message "Zip file to encrypt: $ZipPath"
        Write-Verbose -Message "Output path for encrypted file: $OutputPath"
    }

    process {
        $inStream = $null
        $outStream = $null
        $cryptoStream = $null
        
        try {
            # Create output file with 64-byte header (32 bytes for HMAC, 32 bytes for IV)
            $outStream = [System.IO.File]::Create($OutputPath)
            $outStream.Seek(64, [System.IO.SeekOrigin]::Begin)
            
            # Create encryptor and crypto stream
            $encryptor = $AesObject.CreateEncryptor()
            $cryptoStream = [CryptoStream]::new($outStream, $encryptor, [CryptoStreamMode]::Write)
            
            # Encrypt and copy zip file to output
            $inStream = [System.IO.File]::OpenRead($ZipPath)
            $inStream.CopyTo($cryptoStream)
            $cryptoStream.FlushFinalBlock()
            
            # Close streams to finalize encryption
            $cryptoStream.Close()
            $inStream.Close()
            $outStream.Close()
            
            # Read the encrypted file data
            $fileData = [System.IO.File]::ReadAllBytes($OutputPath)
            
            # Copy IV to header (bytes 32-47)
            [System.Buffer]::BlockCopy($AesObject.IV, 0, $fileData, 32, 16)
            
            # Compute HMAC over encrypted data (starting at byte 64)
            $computedMac = [HMACSHA256]::new($HmacKey).ComputeHash($fileData, 64, $fileData.Length - 64)
            
            # Copy HMAC to header (bytes 0-31)
            [System.Buffer]::BlockCopy($computedMac, 0, $fileData, 0, 32)
            
            # Write updated file with HMAC and IV headers
            [System.IO.File]::WriteAllBytes($OutputPath, $fileData)
            
            return $computedMac
        }
        finally {
            if ($cryptoStream) { $cryptoStream.Dispose() }
            if ($inStream) { $inStream.Dispose() }
            if ($outStream) { $outStream.Dispose() }
        }
    }

    end {
        Write-Debug -Message 'Exiting Protect-crypto_ZipPackage function'
    }
}