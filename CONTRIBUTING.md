# Contributing to RT-MASK

First off, thank you for considering contributing to RT-MASK! It's people like you that make RT-MASK such a great tool.

## Code of Conduct

By participating in this project, you are expected to uphold our Code of Conduct:

1. Be respectful of differing viewpoints and experiences
2. Accept constructive criticism gracefully
3. Focus on what is best for the community
4. Show empathy towards other community members

## How Can I Contribute?

### Reporting Bugs

Before creating bug reports, please check the issue list as you might find out that you don't need to create one. When you are creating a bug report, please include as many details as possible:

* Use a clear and descriptive title
* Describe the exact steps which reproduce the problem
* Provide specific examples to demonstrate the steps
* Describe the behavior you observed after following the steps
* Explain which behavior you expected to see instead and why
* Include screenshots if possible
* Include your environment details:
  - OS version
  - Python/PowerShell/Bash version
  - Tool version
  - Relevant dependencies versions

### Suggesting Enhancements

If you have a suggestion for the project, we'd love to hear it. Enhancement suggestions are tracked as GitHub issues. When creating an enhancement suggestion, please include:

* A clear and descriptive title
* A detailed description of the proposed feature
* Any possible drawbacks or challenges you foresee
* If possible, a rough implementation approach

### Pull Requests

1. Fork the repo and create your branch from `main`
2. If you've added code that should be tested, add tests
3. If you've changed APIs, update the documentation
4. Ensure the test suite passes
5. Make sure your code follows the existing style
6. Run pre-commit hooks to ensure code quality
7. Issue that pull request!

## Development Setup

### Prerequisites

- Python 3.8 or higher
- Git
- pip

### Setting Up Your Environment

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/RT-MASK.git
cd RT-MASK

# Install dependencies (including development tools)
pip install -r requirements.txt

# Install pre-commit hooks
pre-commit install

# Run tests to ensure everything works
pytest tests/
```

### Running Tests

```bash
# Run all tests
pytest tests/

# Run with coverage
pytest --cov=rtmask tests/

# Run specific test file
pytest tests/test_ip_converter.py

# Run with verbose output
pytest -v tests/

# Run and generate HTML coverage report
pytest --cov=rtmask --cov-report=html tests/
```

### Code Quality Checks

Before submitting a PR, run these checks:

```bash
# Format code
black rtmask/ tests/ RT-MASK.py

# Sort imports
isort rtmask/ tests/ RT-MASK.py

# Check code style
flake8 rtmask/ tests/ RT-MASK.py

# Type checking
mypy rtmask/

# Security scanning
bandit -r rtmask/

# Run all pre-commit hooks
pre-commit run --all-files
```

## Styleguides

### Git Commit Messages

* Use the present tense ("Add feature" not "Added feature")
* Use the imperative mood ("Move cursor to..." not "Moves cursor to...")
* Limit the first line to 72 characters or less
* Reference issues and pull requests liberally after the first line
* Consider using conventional commits format:
  - `feat:` for new features
  - `fix:` for bug fixes
  - `docs:` for documentation changes
  - `test:` for adding tests
  - `refactor:` for code refactoring
  - `perf:` for performance improvements
  - `chore:` for maintenance tasks

### Python Styleguide

* Follow [PEP 8](https://pep8.org/) style guide
* Use `black` for code formatting (line length: 120)
* Use `isort` for import sorting
* Add type hints to all function signatures
* Write docstrings for all public functions and classes (Google style)
* Maximum line length: 120 characters
* Use meaningful variable names
* Avoid bare `except:` clauses - catch specific exceptions
* Use f-strings for string formatting
* Prefer pathlib.Path over os.path

Example:

```python
from typing import Optional, List
from pathlib import Path


def process_ip(ip_address: str, validate: bool = True) -> Optional[str]:
    """
    Process an IP address and return its IPv6 representation.

    Args:
        ip_address: The IPv4 address to convert
        validate: Whether to validate the input (default: True)

    Returns:
        IPv6 address string, or None if conversion fails

    Raises:
        ValueError: If the IP address is invalid and validate=True
    """
    if validate and not _is_valid_ip(ip_address):
        raise ValueError(f"Invalid IP address: {ip_address}")
    
    # Implementation here
    return result
```

### PowerShell Styleguide

* Use PascalCase for function names
* Use camelCase for variable names
* Include comment-based help for functions
* Follow [PowerShell Best Practices](https://www.powershellgallery.com/packages/BestPractices)
* Use approved verbs (Get, Set, New, Remove, etc.)
* Write Pester tests for new functions

### Bash Styleguide

* Use lowercase for function names
* Use lowercase for variable names
* Use underscores to separate words in names
* Quote all variable expansions
* Use shellcheck to lint your scripts
* Follow [Google's Shell Style Guide](https://google.github.io/styleguide/shellguide.html)
* Use `set -euo pipefail` for safety
* Write test scripts for new features

## Testing Guidelines

### Writing Tests

* Write tests for all new features
* Update tests when modifying features
* Aim for high test coverage (>80%)
* Use mocking for external dependencies (network, filesystem)
* Test both success and failure cases
* Use descriptive test names

Example test:

```python
def test_ipv4_to_ipv6_conversion():
    """Test correct IPv4 to IPv6 conversion."""
    converter = IPConverter()
    
    # Test standard conversion
    assert converter.ipv4_to_ipv6("192.168.1.1") == "::ffff:c0a8:0101"
    assert converter.ipv4_to_ipv6("10.0.0.1") == "::ffff:0a00:0001"


def test_ipv4_to_ipv6_invalid_input():
    """Test IPv4 to IPv6 conversion with invalid input."""
    converter = IPConverter()
    
    with pytest.raises(ValueError):
        converter.ipv4_to_ipv6("invalid_ip")
```

### Test Structure

* Keep tests in the `tests/` directory
* Name test files `test_*.py`
* Name test functions `test_*`
* Group related tests in classes
* Use fixtures for common setup
* Use parametrize for testing multiple inputs

## Documentation

* Use Markdown for documentation
* Keep language simple and clear
* Include examples for new features
* Update README.md with any new dependencies or features
* Add docstrings to all public functions and classes
* Update CHANGELOG.md following [Keep a Changelog](https://keepachangelog.com/)
* Comment complex code sections

## Security

When contributing security-related features:

* Never commit secrets, API keys, or credentials
* Validate all user inputs
* Use parameterized queries/commands to prevent injection
* Implement proper error handling without exposing sensitive info
* Follow the principle of least privilege
* Document security considerations

If you discover a security vulnerability:

* **Do NOT** open a public issue
* Email the maintainers directly (see README for contact info)
* Provide details about the vulnerability
* Allow reasonable time for a fix before disclosure

## Performance

When making performance-related changes:

* Benchmark before and after
* Consider memory usage
* Avoid premature optimization
* Document performance characteristics
* Consider scalability

## Additional Notes

### Issue and Pull Request Labels

* `bug`: Something isn't working
* `enhancement`: New feature or request
* `documentation`: Improvements or additions to documentation
* `good first issue`: Good for newcomers
* `help wanted`: Extra attention is needed
* `security`: Security-related issue
* `performance`: Performance improvement

### CI/CD Pipeline

All pull requests automatically run through our CI/CD pipeline:

* **Tests**: All tests must pass on Ubuntu, macOS, and Windows
* **Code Quality**: flake8, black, isort checks
* **Type Checking**: mypy validation
* **Security**: bandit and safety scans
* **Coverage**: Code coverage must not decrease

Your PR will not be merged if CI checks fail.

### Review Process

1. Automated checks must pass
2. Code review by at least one maintainer
3. All conversations must be resolved
4. Branch must be up to date with main
5. Maintainer will merge using squash and merge

## Recognition

Contributors who help improve RT-MASK will be recognized in the following ways:

1. Added to the Contributors section in README.md
2. Mentioned in release notes when their feature is included
3. Given credit in code comments for significant contributions

## Getting Help

If you need help with your contribution:

* Check existing documentation and issues
* Ask questions in your PR
* Open a discussion on GitHub
* Be patient and respectful

## License

By contributing to RT-MASK, you agree that your contributions will be licensed under the MIT License.

---

Thank you for contributing to RT-MASK! Your efforts make this project better for everyone. 🎉
