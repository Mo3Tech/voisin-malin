# Contributing to Voisin Malin

Thank you for your help. Bug reports count as much as code.

## Report a bug

[Open an issue](https://github.com/Mo3Tech/voisin-malin/issues/new/choose) with your Windows version, what you did and what you saw. Leave out names, addresses and capture files: they describe someone's network.

## Change the code

```sh
python -m voisin --demo                    # try your change on a fictional network
python -m unittest discover -s tests       # must pass
```

Open a pull request with one subject and a test that fails without your change. GitHub then builds `voisin-malin.exe` and tests it on Windows.

## Rules of the project

- **A feature is done when a test proves it on Windows.** Until then, it is not shown in the app.
- **Read-only.** No attack, no password guessing, no change to the devices of the network.
- **Nothing leaves the PC** without the user's agreement.
- **Python's standard library only.** No third-party package in the app.
- **Original work only.** No code, name or image taken from another tool.

The interface is in English. The names and comments in the code are in French; new ones can be in either language.
