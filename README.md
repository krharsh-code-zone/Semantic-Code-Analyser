# Semantic Code Analyzer

A Python-based semantic code analysis project that explores vulnerability prediction using **AST-based code chunking, UniXcoder embeddings, and vector similarity search**.

## Overview

The project analyzes source code by breaking it into syntax-aware chunks, generating semantic embeddings using UniXcoder, and retrieving similar code examples from a ChromaDB vector database.

The retrieved examples are used to estimate whether the submitted code may contain a vulnerability.

## Workflow

1. **AST Parsing:** Tree-sitter parses source code and helps create structurally meaningful code chunks.
2. **Embedding Generation:** UniXcoder converts code chunks into normalized vector embeddings.
3. **Vector Storage:** ChromaDB stores code embeddings and their associated metadata.
4. **Similarity Retrieval:** The system retrieves similar code examples for the input.
5. **Prediction:** Retrieved labels are used to generate a vulnerability prediction.

## Main Function

The project provides a main prediction function:

```python
from main import custome_code_prediction

prediction = custome_code_prediction(code, language)
```

**Arguments:**
- `code`: Source code to analyze.
- `language`: Programming language of the supplied code.

The function returns the prediction produced by the analysis pipeline.

## Technologies Used

- Python
- Tree-sitter
- UniXcoder
- PyTorch
- Hugging Face Transformers and Datasets
- ChromaDB
- NumPy

## Project Status

This is an experimental research project exploring retrieval-based semantic code vulnerability analysis. It is not intended to replace static analysis tools or professional security auditing.

Predictions are estimates based on retrieved examples and should be independently verified.
