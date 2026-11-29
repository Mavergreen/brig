# Brig for Mavericks

`brig` runs a command in a Mac OS X 10.9 Mavericks VM.
It tries to be extra helpful if the command starts with `claude`, `codex`, or `pi`.

## What's in the VM

Your current working directory and these tools:

- `claude`
- `codex`
- `pi`
- `clang-22` with the 10.9 SDK
- `cmake`
- `rg`
- `fd`

Coming soon: `git`, `jq`, `python3`, and whatever you'd want to add.

## What's not in the VM

- The host's filesystem outside the current working directory (except brig's own agent history for that directory)
- Network, except for an agent's route to its provider (`brig run` gets none)
- Local administrative access (you're neither `root` nor in the `admin` group)
- Your credentials: brig keeps your `brig login` tokens on the host and adds them to the agent's requests on the way out, and nothing else of yours (SSH keys, Keychain, `~/.claude`) is copied in

## Supported host platforms

Same as [packer-plugin-macosx](https://github.com/Mavergreen/packer-plugin-macosx#install), plus a CPU
with AVX and kvm's `ignore_msrs` turned on.

`brig` will tell you if you're missing any prerequisites.

## Build a VM

```sh
brig setup
```

Come back in an hour.

## Configure

```sh
claude setup-token
brig login anthropic
```

## Run

```sh
brig claude
```

## More options

```sh
brig help
```

## Agent login

- Claude: `claude setup-token` on the host, then `brig login anthropic`.
- OpenAI API key: `brig login openai`.
- ChatGPT: don't copy your `~/.codex/auth.json`, make a dedicated login:

```sh
export CODEX_HOME=$(mktemp -d)
codex -c 'cli_auth_credentials_store="file"' login
brig login chatgpt < "$CODEX_HOME/auth.json"
rm -rf "$CODEX_HOME"; unset CODEX_HOME
```
