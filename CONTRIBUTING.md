# Contributing to LOLDrivers 🚗💨

First off, thank you for considering contributing to LOLDrivers! Your help is invaluable in keeping this project up-to-date and useful for the community.

The following guidelines will help you understand how to contribute effectively.

## 📝 Reporting Issues

If you find a bug or an issue, please create a new issue on the [GitHub repository](https://github.com/magicsword-io/LOLDrivers/issues) with the following information:

1. A clear and descriptive title
2. A detailed description of the issue
3. Steps to reproduce the issue, if applicable
4. The expected behavior and the actual behavior
5. Any additional information that might help troubleshoot the issue

## 🛠️ Submitting Pull Requests (PRs)

1. Fork the [LOLDrivers repository](https://github.com/magicsword-io/LOLDrivers) and clone your fork to your local machine.

2. Create a new branch for your changes:

```
git checkout -b your-feature-branch
```

3. Make your changes and commit them to your branch:

```
git add .
git commit -m "Your commit message"
```

4. Push your changes to your fork:

```
git push origin your-feature-branch
```

5. Create a new Pull Request (PR) against the upstream repository:

* Go to the [LOLDrivers repository](https://github.com/magicsword-io/LOLDrivers) on GitHub
* Click the "New Pull Request" button
* Choose your fork and your feature branch
* Add a clear and descriptive title and a detailed description of your changes
* Submit the Pull Request

## 📚 Adding or Updating YAML Files

To create a new YAML file for a driver or update an existing one, use the provided [YML-Template](YML-Template.yml) and follow the guidelines in the template.

When bundling a driver specimen, put it in `drivers/<MD5>.bin`, alongside its metadata in
`yaml/<Id>.yaml`. Run `git lfs install` once on your machine, then stage and commit
the sample and YAML together. The wildcard in [`drivers/.gitattributes`](drivers/.gitattributes)
already tracks every `.bin` sample with Git LFS, including new files.

A vendor advisory or a primary research report that explicitly identifies an
affected driver by exact raw SHA-256 can support a hash-only entry without a
bundled specimen. Cite the report, label the sample as report-attributed, and
omit digests and signing metadata the source does not establish. A shared
filename or version alone does not establish that a different hash is affected.

Check for existing records and sample hashes before adding a new observation.
If a reviewed sample is shared across records, follow the
[sample ownership and compatibility guide](docs/sample-associations.md).
Keep distinct evidence even when filenames or hashes match.

Do not run `git lfs track` for individual driver filenames or add per-sample rules
to the root `.gitattributes`. Those duplicate rules cause merge conflicts when
independent driver contributions are merged.

Before submitting catalog or detection changes, run the [indicator safety checks](docs/indicator-safety.md).
Use exact sample hashes for blocking. Names and signing metadata are research or
hunting context; unavailable hashes must be omitted. Research-only samples require
`DetectionScope: context-only` and a `ContextReason` and cannot produce detections.

## 📖 Updating Documentation

If you find any errors or gaps in the documentation, or if you have suggestions for improvements, feel free to create a new issue or submit a PR with your proposed changes.

## 📜 Code of Conduct

By participating in this project, you agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

Thank you for contributing to LOLDrivers! 🚀
