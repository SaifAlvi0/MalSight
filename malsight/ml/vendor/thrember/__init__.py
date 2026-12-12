"""Vendored feature extractor from EMBER2024 (package ``thrember``).

Source: https://github.com/FutureComputing4AI/EMBER2024, commit
0ef753e81d98bf209f71b03cd331dfc190b5b54d (the commit the MalSight EMBER2024
models were trained against). Licence: Apache-2.0, see LICENSE in this folder.

Only ``features.py`` and ``pefile_warnings.txt`` are copied, unchanged. The
upstream package's ``__init__`` also imports its training and download code
(polars, lightgbm, huggingface_hub), which the web app does not need; vendoring
the one module keeps the app image small and pins the feature vector to exactly
the code the training data was made with.
"""
