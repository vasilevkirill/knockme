# Knockme

Knockme is a command-line client for port knocking. It sends an ordered sequence of TCP and UDP packets to a host. A firewall configured to recognize that sequence can temporarily allow your client IP to reach a protected service.

Knockme sends the sequence. Connect to the protected service separately using its regular client.

## Getting started

Check [GitHub Releases](https://github.com/vasilevkirill/knockme/releases) for available builds. The project was designed with Windows, Linux, and macOS in mind. Run `knockme --help` to see the options supported by your build.

The examples use documentation-only addresses. Replace them with values for your own test environment and match your firewall's configured sequence.

## Send a sequence directly

```sh
knockme --command="H:192.0.2.10,T:40000,T:40001,U:40002"
```

`H` identifies the destination. `T` marks a TCP port and `U` marks a UDP port. The client processes the entries from left to right. You can also use a hostname. If it resolves to multiple IPv4 addresses through DNS A records, Knockme sends the sequence to each address.

## Load sequences from DNS

Create a TXT record on a domain you administer with a value such as `H:192.0.2.10,T:40000,T:40001,U:40002`. Then run:

```sh
knockme --action=dns --command="knock.example.com"
```

Update the TXT record to change the centrally managed configuration. The documented client queries records over DNS over HTTPS (DoH) and handles multiple TXT records for the same name. It also supports encrypted configuration strings. Run `knockme --help` for the encryption and password options available in your build.

## Repeat a sequence and inspect output

```sh
knockme --command="H:192.0.2.10,T:40000,T:40001,U:40002" --loop=1 --verbose
```

`--loop=1` repeats the sequence every minute. `--verbose` enables additional output.

## Further reading

Read the [Knockme project article in Russian](https://vasilevkirill.ru/?p=739) for the project's background and more usage examples.
