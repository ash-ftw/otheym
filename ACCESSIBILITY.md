# Accessibility

InstallWitness should be usable by everyone who installs npm packages on Linux,
including people who use a screen reader, magnification or only a keyboard. A barrier
is a bug.

## What you can expect

- All output is plain text that is printed once. There are no colours, animations,
  spinners or prompts.
- Severity is written as a word, `[high]` or `[medium]`, and never shown by colour alone.
- Findings are listed from most to least severe, always with the same labels.
- `--json FILE` saves the report, so that you can read it in another tool.
  `installwitness report FILE` prints it again.
- Exit codes give the result without reading the output.

npm prints its own output during the install, and it can use colour and a spinner. To
turn both off, use `npm install --no-color --no-progress`.

## Supported environments

Any terminal on a system listed under Status in the [README](README.md). Output in
English only.

## Known limitations

- InstallWitness has not been tested with a screen reader or a braille display yet.
  Reports about how it works for you are very welcome.
- Long paths and explanations are not wrapped to the width of the terminal.
- The summary cannot be shortened. It always ends with the list of limits.
- The video has no sound or audio description. Its content is written out below.

## Report a barrier

Open an [accessibility issue](https://github.com/ash-ftw/installwitness/issues/new?template=4-accessibility.yml).
You do not need to know the cause or share details about yourself. Volunteers maintain
this project, so there is no fixed response time, but barriers that stop someone from
using it come before new features.

## For contributors

- Never give information by colour, symbols or position alone.
- Give every image a text alternative, and every video a transcript.
- Write in plain language, and use real headings, lists and link texts.

## Video transcript

The video in the README lasts 44 seconds and has captions but no sound.

1. "npm install runs other people's code. On your computer, with access to your files."
2. "This is all npm tells you." A terminal runs `npm install ../color-helper.tgz` and
   prints "added 1 package in 361ms". A note says that color-helper is a harmless demo
   package that imitates an attack.
3. "Now run it with InstallWitness." The terminal runs
   `sudo ./installwitness run -- npm install ../color-helper.tgz` and prints 3 findings:
   - "It opened your SSH private key." High: sensitive-read, `/home/dev/.ssh/id_rsa`.
   - "It changed your shell startup file." High: persistence-write, `/home/dev/.bashrc`.
   - "It contacted an unexpected address." Medium: unexpected-connection, tcp
     127.0.0.1:4444.
4. "Each finding names the package." The package name, color-helper@1.0.0, lights up in
   all three.
5. "The Linux kernel reports what each process in the install does." npm starts sh,
   which starts node setup.js. Recorded are the programs it starts, the files it opens
   or changes, and the addresses it contacts.
6. "It warns. It never blocks. No findings does not mean a package is safe."
7. "InstallWitness. See what npm install does. Open source, for Linux.
   github.com/ash-ftw/installwitness"
