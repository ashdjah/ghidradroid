// JNI bridge that runs llama.cpp (GGUF) inference for the on-device AI provider.
// One model and one context are kept in memory at a time. Loading, generation and
// unloading are serialized with a mutex; cancellation is lock-free via an atomic flag.

#include <jni.h>
#include <android/log.h>
#include <ggml.h>
#include <llama.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr const char * kTag = "SmaliLlama";
constexpr int kMinContext = 512;
constexpr int kMaxContext = 8192;
constexpr int kBatchSize = 256;
constexpr int kMaxOutputTokens = 2048;
constexpr int kSamplerTopK = 40;
constexpr const char * kThinkOpen = "<" "think" ">";

// Chat templates such as Qwen3 and DeepSeek-R1 pre-open a thinking block in the
// assistant prompt. When the prompt ends inside that block, a model that runs out
// of tokens emits no closing tag; mark the block explicitly so the UI still shows
// the unfinished reasoning as thinking instead of as the final answer.
bool prompt_ends_inside_think(const std::string & prompt) {
    size_t end = prompt.size();
    while (end > 0) {
        const char c = prompt[end - 1];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
            --end;
        } else {
            break;
        }
    }
    const size_t tag_len = std::strlen(kThinkOpen);
    if (end < tag_len) return false;
    return prompt.compare(end - tag_len, tag_len, kThinkOpen) == 0;
}

std::mutex g_mutex;
llama_model * g_model = nullptr;
llama_context * g_context = nullptr;
std::atomic<bool> g_cancel{false};
std::once_flag g_init_once;

void android_log_callback(enum ggml_log_level level, const char * text, void * /*user_data*/) {
    if (text == nullptr) return;
    int priority = ANDROID_LOG_INFO;
    switch (level) {
        case GGML_LOG_LEVEL_ERROR: priority = ANDROID_LOG_ERROR; break;
        case GGML_LOG_LEVEL_WARN:  priority = ANDROID_LOG_WARN;  break;
        case GGML_LOG_LEVEL_DEBUG: priority = ANDROID_LOG_DEBUG; break;
        case GGML_LOG_LEVEL_CONT:  priority = ANDROID_LOG_DEBUG; break;
        default: break;
    }
    __android_log_write(priority, kTag, text);
}

void init_backend_once() {
    std::call_once(g_init_once, []() {
        llama_log_set(android_log_callback, nullptr);
        ggml_log_set(android_log_callback, nullptr);
        llama_backend_init();
    });
}

void unload_locked() {
    if (g_context != nullptr) {
        llama_free(g_context);
        g_context = nullptr;
    }
    if (g_model != nullptr) {
        llama_model_free(g_model);
        g_model = nullptr;
    }
}

void throw_java(JNIEnv * env, const std::string & message) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    jclass cls = env->FindClass("java/lang/RuntimeException");
    if (cls == nullptr) return;
    env->ThrowNew(cls, message.c_str());
    env->DeleteLocalRef(cls);
}

std::string json_escape(const char * raw) {
    std::string out;
    if (raw == nullptr) return out;
    for (const unsigned char * p = reinterpret_cast<const unsigned char *>(raw); *p != 0; ++p) {
        const unsigned char c = *p;
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                // Bytes >= 0x80 are UTF-8 sequence bytes; pass them through so
                // non-ASCII text (for example Turkish) stays valid UTF-8.
                if (c < 0x20 || c == 0x7f) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string jbyte_array_to_string(JNIEnv * env, jbyteArray array) {
    if (array == nullptr) return {};
    const jsize len = env->GetArrayLength(array);
    std::string out(static_cast<size_t>(len), '\0');
    if (len > 0) {
        env->GetByteArrayRegion(array, 0, len, reinterpret_cast<jbyte *>(&out[0]));
    }
    return out;
}

void send_bytes(JNIEnv * env, jobject sink, jmethodID on_token, const std::string & bytes) {
    if (bytes.empty() || sink == nullptr || on_token == nullptr) return;
    jbyteArray array = env->NewByteArray(static_cast<jsize>(bytes.size()));
    if (array == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    env->SetByteArrayRegion(array, 0, static_cast<jsize>(bytes.size()),
                            reinterpret_cast<const jbyte *>(bytes.data()));
    env->CallVoidMethod(sink, on_token, array);
    env->DeleteLocalRef(array);
    if (env->ExceptionCheck()) env->ExceptionClear();
}

// Returns true when a full sequence is available (or one invalid byte was consumed).
// Returns false when the pending bytes end in an incomplete multi-byte sequence.
bool next_utf8_chunk(const unsigned char * p, size_t avail, size_t & len, bool & valid) {
    const unsigned char c = p[0];
    if (c < 0x80) {
        len = 1;
        valid = true;
        return true;
    }
    int need = 0;
    uint32_t cp = 0;
    uint32_t min_cp = 0;
    if ((c & 0xE0) == 0xC0) {
        need = 2; cp = c & 0x1F; min_cp = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
        need = 3; cp = c & 0x0F; min_cp = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
        need = 4; cp = c & 0x07; min_cp = 0x10000;
    } else {
        len = 1;
        valid = false;
        return true;
    }
    if (avail < static_cast<size_t>(need)) return false;
    for (int i = 1; i < need; ++i) {
        if ((p[i] & 0xC0) != 0x80) {
            len = 1;
            valid = false;
            return true;
        }
        cp = (cp << 6) | (p[i] & 0x3F);
    }
    if (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        len = 1;
        valid = false;
        return true;
    }
    len = static_cast<size_t>(need);
    valid = true;
    return true;
}

// Emits only complete, well-formed UTF-8 chunks so each Java String conversion is valid.
void flush_utf8(JNIEnv * env, jobject sink, jmethodID on_token, std::string & pending, bool flush_all) {
    std::string out;
    size_t i = 0;
    while (i < pending.size()) {
        size_t len = 1;
        bool valid = false;
        if (!next_utf8_chunk(reinterpret_cast<const unsigned char *>(pending.data()) + i,
                             pending.size() - i, len, valid)) {
            if (flush_all) {
                out += "\xEF\xBF\xBD";
                i = pending.size();
                break;
            }
            break;
        }
        if (valid) {
            out.append(pending, i, len);
        } else {
            out += "\xEF\xBF\xBD";
        }
        i += len;
    }
    pending.erase(0, i);
    send_bytes(env, sink, on_token, out);
}

std::vector<llama_token> tokenize_text(const llama_vocab * vocab, const std::string & text) {
    const int32_t needed = -llama_tokenize(vocab, text.data(), static_cast<int32_t>(text.size()),
                                           nullptr, 0, true, true);
    if (needed <= 0) throw std::runtime_error("failed to tokenize the prompt");
    std::vector<llama_token> tokens(static_cast<size_t>(needed));
    const int32_t written = llama_tokenize(vocab, text.data(), static_cast<int32_t>(text.size()),
                                           tokens.data(), static_cast<int32_t>(tokens.size()), true, true);
    if (written < 0) throw std::runtime_error("failed to tokenize the prompt");
    tokens.resize(static_cast<size_t>(written));
    return tokens;
}

std::string token_piece(const llama_vocab * vocab, llama_token token) {
    char buf[256];
    int n = llama_token_to_piece(vocab, token, buf, static_cast<int32_t>(sizeof(buf)), 0, false);
    if (n >= 0) return std::string(buf, static_cast<size_t>(n));
    const int needed = -n;
    if (needed <= 0 || needed > (1 << 20)) return {};
    std::vector<char> big(static_cast<size_t>(needed));
    n = llama_token_to_piece(vocab, token, big.data(), static_cast<int32_t>(big.size()), 0, false);
    if (n <= 0) return {};
    return std::string(big.data(), static_cast<size_t>(n));
}

std::string format_chat(
    const std::vector<std::string> & roles,
    const std::vector<std::string> & contents
) {
    std::vector<llama_chat_message> messages(roles.size());
    for (size_t i = 0; i < roles.size(); ++i) {
        messages[i].role = roles[i].c_str();
        messages[i].content = contents[i].c_str();
    }
    const char * model_template = llama_model_chat_template(g_model, nullptr);
    const char * candidates[2] = { model_template, "chatml" };
    for (const char * tmpl : candidates) {
        if (tmpl == nullptr || tmpl[0] == '\0') continue;
        int32_t needed = llama_chat_apply_template(tmpl, messages.data(), messages.size(), true, nullptr, 0);
        if (needed <= 0) continue;
        std::vector<char> buf(static_cast<size_t>(needed) + 16, '\0');
        const int32_t written = llama_chat_apply_template(tmpl, messages.data(), messages.size(), true,
                                                          buf.data(), static_cast<int32_t>(buf.size()));
        if (written > 0 && written <= static_cast<int32_t>(buf.size())) {
            return std::string(buf.data(), static_cast<size_t>(written));
        }
    }
    throw std::runtime_error("chat template is not supported by this model");
}

void batch_set_tokens(
    llama_batch_ext * batch,
    const llama_token * tokens,
    int32_t n_tokens,
    llama_pos pos0,
    bool output_logits
) {
    llama_batch_ext_clear(batch);
    for (int32_t i = 0; i < n_tokens; ++i) {
        const int32_t idx = llama_batch_ext_add_token(batch, 0, tokens[i]);
        if (idx < 0) throw std::runtime_error("failed to build the token batch");
        const llama_pos pos = pos0 + i;
        llama_batch_ext_set_pos(batch, idx, &pos);
    }
    if (output_logits) {
        llama_batch_ext_set_output_logits(batch, n_tokens - 1, true);
    }
}

bool abort_callback(void * /*data*/) {
    return g_cancel.load(std::memory_order_relaxed);
}

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_smaliatlas_app_LocalAiEngine_nativeLoad(
    JNIEnv * env,
    jobject /*thiz*/,
    jstring jpath,
    jint jcontext_size,
    jint jthreads
) {
    init_backend_once();
    std::lock_guard<std::mutex> lock(g_mutex);
    g_cancel.store(false);
    try {
        if (jpath == nullptr) throw std::runtime_error("model path is empty");
        const char * raw_path = env->GetStringUTFChars(jpath, nullptr);
        if (raw_path == nullptr) throw std::runtime_error("model path is invalid");
        std::string path(raw_path);
        env->ReleaseStringUTFChars(jpath, raw_path);
        if (path.empty()) throw std::runtime_error("model path is empty");

        unload_locked();

        llama_model_params model_params = llama_model_default_params();
        model_params.n_gpu_layers = 0;
        model_params.split_mode = LLAMA_SPLIT_MODE_NONE;
        model_params.load_mode = LLAMA_LOAD_MODE_MMAP;
        model_params.lazy_mode = LLAMA_LAZY_MODE_OFF;

        llama_model * model = llama_model_load_from_file(path.c_str(), model_params);
        if (model == nullptr) throw std::runtime_error("failed to load GGUF model");

        const int trained_ctx = llama_model_n_ctx_train(model);
        const int requested_ctx = std::clamp(static_cast<int>(jcontext_size), kMinContext, kMaxContext);
        int context_size = trained_ctx > 0 ? std::min(requested_ctx, trained_ctx) : requested_ctx;
        context_size = std::max(context_size, kMinContext);
        const int threads = std::clamp(static_cast<int>(jthreads), 1, 8);

        llama_context_params context_params = llama_context_default_params();
        context_params.n_ctx = static_cast<uint32_t>(context_size);
        context_params.n_batch = std::min<uint32_t>(static_cast<uint32_t>(kBatchSize), static_cast<uint32_t>(context_size));
        context_params.n_ubatch = context_params.n_batch;
        context_params.n_threads = threads;
        context_params.n_threads_batch = threads;
        context_params.no_perf = true;

        llama_context * context = llama_init_from_model(model, context_params);
        if (context == nullptr) {
            llama_model_free(model);
            throw std::runtime_error("not enough memory to create the model context");
        }

        g_model = model;
        g_context = context;

        char desc[256] = {0};
        llama_model_desc(model, desc, sizeof(desc));
        const char * tmpl = llama_model_chat_template(model, nullptr);
        const bool has_template = tmpl != nullptr && tmpl[0] != '\0';

        std::string json;
        json += "{";
        json += "\"desc\":\"" + json_escape(desc) + "\",";
        json += "\"nCtx\":" + std::to_string(llama_n_ctx(context)) + ",";
        json += "\"nCtxTrain\":" + std::to_string(trained_ctx) + ",";
        json += "\"params\":" + std::to_string(static_cast<unsigned long long>(llama_model_n_params(model))) + ",";
        json += "\"size\":" + std::to_string(static_cast<unsigned long long>(llama_model_size(model))) + ",";
        json += "\"chatTemplate\":" + std::string(has_template ? "true" : "false");
        json += "}";
        return env->NewStringUTF(json.c_str());
    } catch (const std::exception & error) {
        throw_java(env, error.what());
    } catch (...) {
        throw_java(env, "unknown error while loading the GGUF model");
    }
    return nullptr;
}

extern "C" JNIEXPORT void JNICALL
Java_com_smaliatlas_app_LocalAiEngine_nativeGenerate(
    JNIEnv * env,
    jobject /*thiz*/,
    jobjectArray jroles,
    jobjectArray jcontents,
    jint jmax_tokens,
    jfloat jtemperature,
    jfloat jtop_p,
    jint jseed,
    jobject sink
) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_cancel.store(false);

    if (g_model == nullptr || g_context == nullptr) {
        throw_java(env, "Model not loaded");
        return;
    }
    if (jroles == nullptr || jcontents == nullptr || sink == nullptr) {
        throw_java(env, "Invalid generation request");
        return;
    }
    const jsize n_messages = env->GetArrayLength(jroles);
    if (n_messages <= 0 || env->GetArrayLength(jcontents) != n_messages) {
        throw_java(env, "Invalid message list");
        return;
    }

    jclass sink_class = env->GetObjectClass(sink);
    if (sink_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        throw_java(env, "Invalid token callback");
        return;
    }
    jmethodID on_token = env->GetMethodID(sink_class, "onToken", "([B)V");
    env->DeleteLocalRef(sink_class);
    if (on_token == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        throw_java(env, "Token callback method not found");
        return;
    }

    llama_sampler * sampler = nullptr;
    llama_batch_ext * batch = nullptr;
    try {
        std::vector<std::string> roles;
        std::vector<std::string> contents;
        roles.reserve(static_cast<size_t>(n_messages));
        contents.reserve(static_cast<size_t>(n_messages));
        for (jsize i = 0; i < n_messages; ++i) {
            jbyteArray jrole = static_cast<jbyteArray>(env->GetObjectArrayElement(jroles, i));
            jbyteArray jcontent = static_cast<jbyteArray>(env->GetObjectArrayElement(jcontents, i));
            if (jrole == nullptr || jcontent == nullptr) {
                if (jrole != nullptr) env->DeleteLocalRef(jrole);
                if (jcontent != nullptr) env->DeleteLocalRef(jcontent);
                throw std::runtime_error("Invalid message data");
            }
            roles.push_back(jbyte_array_to_string(env, jrole));
            contents.push_back(jbyte_array_to_string(env, jcontent));
            env->DeleteLocalRef(jrole);
            env->DeleteLocalRef(jcontent);
        }

        const std::string prompt = format_chat(roles, contents);
        const llama_vocab * vocab = llama_model_get_vocab(g_model);
        std::vector<llama_token> prompt_tokens = tokenize_text(vocab, prompt);

        const int n_ctx = static_cast<int>(llama_n_ctx(g_context));
        if (static_cast<int>(prompt_tokens.size()) >= n_ctx - 8) {
            throw std::runtime_error(
                "context: the prompt needs " + std::to_string(prompt_tokens.size()) +
                " tokens but the model context holds " + std::to_string(n_ctx) + " tokens"
            );
        }

        int max_new = std::clamp(static_cast<int>(jmax_tokens), 1, kMaxOutputTokens);
        max_new = std::min(max_new, n_ctx - static_cast<int>(prompt_tokens.size()) - 1);
        if (max_new <= 0) throw std::runtime_error("context: no room left for a reply");
        const float temperature = std::clamp(static_cast<float>(jtemperature), 0.0f, 2.0f);
        const float top_p = std::clamp(static_cast<float>(jtop_p), 0.05f, 1.0f);
        const uint32_t seed = static_cast<uint32_t>(jseed);

        llama_sampler_chain_params sampler_params = llama_sampler_chain_default_params();
        sampler = llama_sampler_chain_init(sampler_params);
        if (sampler == nullptr) throw std::runtime_error("failed to create the sampler");
        if (temperature < 0.01f) {
            llama_sampler_chain_add(sampler, llama_sampler_init_greedy());
        } else {
            llama_sampler_chain_add(sampler, llama_sampler_init_top_k(kSamplerTopK));
            llama_sampler_chain_add(sampler, llama_sampler_init_top_p(top_p, 1));
            llama_sampler_chain_add(sampler, llama_sampler_init_temp(temperature));
            llama_sampler_chain_add(sampler, llama_sampler_init_dist(seed));
        }

        batch = llama_batch_ext_init(g_context);
        if (batch == nullptr) throw std::runtime_error("failed to create the token batch");

        llama_memory_clear(llama_get_memory(g_context), false);
        llama_set_abort_callback(g_context, abort_callback, nullptr);

        const int batch_size = std::max(1, std::min(kBatchSize, n_ctx));
        const int n_prompt = static_cast<int>(prompt_tokens.size());
        for (int offset = 0; offset < n_prompt; offset += batch_size) {
            if (g_cancel.load(std::memory_order_relaxed)) break;
            const int count = std::min(batch_size, n_prompt - offset);
            const bool last_chunk = offset + count == n_prompt;
            batch_set_tokens(batch, prompt_tokens.data() + offset, count, offset, last_chunk);
            const int status = llama_process(g_context, LLAMA_PROCESS_TYPE_DECODE, batch);
            if (status != 0) {
                if (g_cancel.load(std::memory_order_relaxed)) break;
                throw std::runtime_error("llama_process failed while reading the prompt (code " + std::to_string(status) + ")");
            }
        }

        const bool preopened_think = prompt_ends_inside_think(prompt);

        if (!g_cancel.load(std::memory_order_relaxed)) {
            if (preopened_think) send_bytes(env, sink, on_token, std::string(kThinkOpen));
            std::string pending_utf8;
            int n_past = n_prompt;
            for (int produced = 0; produced < max_new; ++produced) {
                if (g_cancel.load(std::memory_order_relaxed)) break;
                const llama_token token = llama_sampler_sample(sampler, g_context, -1);
                if (llama_vocab_is_eog(vocab, token)) break;
                if (!llama_vocab_is_control(vocab, token)) {
                    pending_utf8 += token_piece(vocab, token);
                    flush_utf8(env, sink, on_token, pending_utf8, false);
                }
                if (produced + 1 >= max_new) break;
                if (g_cancel.load(std::memory_order_relaxed)) break;
                batch_set_tokens(batch, &token, 1, n_past, true);
                ++n_past;
                const int status = llama_process(g_context, LLAMA_PROCESS_TYPE_DECODE, batch);
                if (status != 0) {
                    if (g_cancel.load(std::memory_order_relaxed)) break;
                    throw std::runtime_error("llama_process failed while generating a reply (code " + std::to_string(status) + ")");
                }
            }
            flush_utf8(env, sink, on_token, pending_utf8, true);
        }

        llama_set_abort_callback(g_context, nullptr, nullptr);
        llama_batch_ext_free(batch);
        llama_sampler_free(sampler);
    } catch (const std::exception & error) {
        if (g_context != nullptr) llama_set_abort_callback(g_context, nullptr, nullptr);
        if (batch != nullptr) llama_batch_ext_free(batch);
        if (sampler != nullptr) llama_sampler_free(sampler);
        throw_java(env, error.what());
    } catch (...) {
        if (g_context != nullptr) llama_set_abort_callback(g_context, nullptr, nullptr);
        if (batch != nullptr) llama_batch_ext_free(batch);
        if (sampler != nullptr) llama_sampler_free(sampler);
        throw_java(env, "unknown error while generating a reply");
    }
}

extern "C" JNIEXPORT void JNICALL
Java_com_smaliatlas_app_LocalAiEngine_nativeCancel(JNIEnv * /*env*/, jobject /*thiz*/) {
    g_cancel.store(true, std::memory_order_relaxed);
}

extern "C" JNIEXPORT void JNICALL
Java_com_smaliatlas_app_LocalAiEngine_nativeUnload(JNIEnv * /*env*/, jobject /*thiz*/) {
    g_cancel.store(true, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lock(g_mutex);
    unload_locked();
    g_cancel.store(false, std::memory_order_relaxed);
}
