# Contributing to PDM

Thank you for your interest in contributing to the Process Dependency Model (PDM).

PDM is an open-source Linux process diagnostics SDK that uses eBPF-based kernel evidence to identify signals, discover patterns, and generate diagnostic hypotheses.

Contributions that improve reliability, portability, diagnostic capabilities, documentation, and usability are welcome.

## 1. Reporting Issues

If you encounter a defect or unexpected behaviour:

- Check whether the issue has already been reported.
- Open a GitHub Issue with a clear description.
- Mention the PDM version and Linux distribution.
- Include relevant logs, error messages, and reproduction steps.
- Describe the expected and actual behaviour.

For security vulnerabilities, follow the instructions in `SECURITY.md` instead of opening a public issue.

## 2. Suggesting Enhancements

Feature requests and improvements can be submitted through GitHub Issues or Discussions.

Please explain:
- The problem being addressed.
- The proposed improvement.
- Its expected impact on PDM users.
- Any relevant technical considerations.

## 3. Code Contributions

Before submitting code:

1. Open an issue or discussion to describe the proposed change.
2. Discuss significant architectural changes before implementation.
3. Keep changes focused and consistent with the existing architecture.
4. Include relevant tests where applicable.
5. Update documentation when behaviour or functionality changes.

## 4. Platform-Specific Source Trees

PDM V1 maintains separate source trees for supported Linux distributions:

- `source/ubuntu-24.04/`
- `source/rhel-8.10/`
- `source/rhel-9.9/`

These source trees contain platform-specific implementation and build configurations.

Contributors should preserve these distinctions and avoid assuming that a change applicable to one platform can automatically be applied to the others.

Where a change affects multiple platforms, validate it against each affected build.

## 5. Build and Testing

PDM uses eBPF, libbpf, and Linux kernel capabilities.

Contributors should:

- Follow the relevant platform README and Developer Guide.
- Build using the appropriate platform-specific build configuration.
- Test changes on the affected Linux distribution.
- Consider kernel capability differences and runtime dependencies.
- Avoid introducing unnecessary runtime overhead.

Where testing across all supported platforms is not possible, clearly document the platforms and environments tested.

## 6. Pull Request Guidelines

Submit contributions through GitHub Pull Requests.

A pull request should include:

- A clear description of the change.
- The issue it addresses, where applicable.
- The affected platform or source trees.
- Build and testing details.
- Documentation updates, if required.

Keep pull requests focused and avoid combining unrelated changes.

The maintainer will review contributions before merging them.

## 7. Scope and Compatibility

PDM is designed as a lightweight Linux process diagnostics SDK.

Contributions should consider:

- Minimal runtime overhead.
- Kernel capability-driven provider selection.
- Reliability and safe handling of kernel evidence.
- Compatibility with supported Linux distributions.
- Consistency with the Evidence → Signals → Patterns → Hypotheses diagnostic model.

## 8. License

By submitting a contribution, you agree that your contribution will be licensed under the Apache License 2.0, consistent with the PDM project license.

Thank you for helping improve PDM.