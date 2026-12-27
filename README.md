# mysql-goose

A MySQL client for the [Goose programming language](https://github.com/aardappel/goose), not the `pressly/goose` database migration tool.

> **Early stage:** there is no working version yet. The repository holds only spikes, and nothing you can use in a program.

The goal is a library that connects a Goose program to MySQL 9.7 LTS, with TLS, prepared statements, typed rows and transactions, and with the protocol written in Goose.

It is developed with the Goose release named in [`GOOSE_REVISION`](GOOSE_REVISION).

## License

[Apache-2.0](LICENSE)
