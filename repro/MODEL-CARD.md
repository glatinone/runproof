# receipt-lm-rnn-v1

A deliberately narrow, locally trained, open-weight word-level language model. Its job is to turn an English receipt request into an allowed command. It is not a pretrained general-purpose LLM. The full checkpoint, vocabulary and synthetic training grammar come with the source, and the same checkpoint is inside every signed replay bundle. No model registry, hosted inference or third-party training data is required.

## Training and decoding

`train.py` uses an authored grammar and next-word cross-entropy across complete sequences. Each training sequence starts with a training marker; deployment prompts omit it. The command segment receives more weight than the prompt segment. This small exercise is not a generalization benchmark: test prompts reuse many training fragments.

For each token, inference updates the recurrent state with the token's learned embedding, the recurrent matrix, and tanh. A learned linear output layer maps that state to logits over the full vocabulary. Greedy decoding feeds each newly generated word back into the network until it generates the end token. The seed determines initialization, training minibatches and exact-tie handling. A fixed allow-list interprets the completed phrase as a local receipt operation. The model neither sees the reference action during generation nor executes shell commands.

The canonical JSON checkpoint contains the vocabulary and little-endian float32 weight arrays encoded in base64. The signed manifest pins the SHA-256 of that entire checkpoint. The replay program checks its signature and checkpoint digest, regenerates the command and runs the operation before comparing output bytes. It does not read an external checkpoint or training corpus. A trusted runtime, verifier and public key are still required. Training uses NumPy. Decoding uses Python arithmetic, and portability to other hardware and software versions is untested.

## Reading the outcome

Replay equality covers the generated command, its computed receipt value and newlines. Intent accuracy is scored separately using a manually assigned expected operation and the receipt data. See the replay section of the current RUNLOG for results and limitations. A correct signature and exact replay cannot establish that the model chose the right operation.
