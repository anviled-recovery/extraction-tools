# Info

Local extraction tools for cryptowallets and password managers.

This repository contains Python scripts that extract limited verification data for password recovery. Most output formats are intended for Anviled’s recovery tooling. Compatibility with standard Hashcat releases is documented for individual extractors.

The repository contains extraction tools only. Anviled’s password recovery engines and custom Hashcat modules are not included.

## Security

The extractors run locally, work offline, and do not transmit data. They read local wallet files without modifying them and display the result in the terminal and in a .txt file saved in the current directory.

Wallet extractors retain only the verification material needed to check password candidates. The exported data does not allow recovery of the wallet’s seed phrase or private keys, even after the password is found.

## Recovery Tools

| Category | Directory |
| --- | --- |
| Cryptowallets | [Wallet extractors](wallets/) |
| Password managers | [Password manager extractors](password-managers/) |

Each application has its own directory containing the extractor source code, instructions, and dependency requirements.

## Getting started

1. Download this repository using **Code → Download ZIP**.
2. Extract the archive.
3. Open the directory for your wallet or password manager.
4. Follow its README.md to install Python dependencies and run the extractor.
5. Copy the result from the terminal or use the generated `.txt` file.

Windows and macOS are supported. Python is required; additional dependencies vary by extractor.

## Using the result

Not every exported hash is supported by an official hash mode. Check the extractor’s README for output compatibility.

For recovery assistance from Anviled, follow the appropriate submission guide:

- [Wallet recovery inquiry](docs/wallet-recovery-inquiry.md)
- [Password manager recovery inquiry](docs/password-manager-recovery-inquiry.md)

If your application is not listed or extraction fails, contact us. For an initial wallet inquiry without an extracted hash, omit the Hash and Password guesses fields.

## Contact

Email: [recovery@anviled.io](mailto:recovery@anviled.io)

Alternative contact channels and OpenPGP instructions are available on [anviled.io](https://anviled.io/#contacts).

See the website for [service terms and fees](https://anviled.io/#pricing).

## License

The original code in this repository is licensed under the [MIT License](LICENSE). Adapted and third-party components retain their applicable license and copyright notices.
