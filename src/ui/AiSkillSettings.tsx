import { useState } from 'react';
import { Check, Pencil, Plus, Trash2, X } from 'lucide-react';
import {
  MAX_AI_SKILL_DESC_CHARS, MAX_AI_SKILL_INSTRUCTION_CHARS, MAX_AI_SKILL_NAME_CHARS, MAX_CUSTOM_AI_SKILLS,
  nextCustomAiSkillId, normalizeAiSkillDescription, normalizeAiSkillInstruction, normalizeAiSkillName,
  type CustomAiSkill,
} from '../core/ai-skills';
import { useI18n } from '../i18n';
import { useSettings } from './settings-context';

type SkillFormError = 'name' | 'instruction' | null;

/** Custom AI skill manager shown in the AI section of Settings. */
export default function AiSkillSettings() {
  const { t } = useI18n();
  const { settings, updateSettings } = useSettings();
  const skills = settings.customAiSkills;
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [instruction, setInstruction] = useState('');
  const [error, setError] = useState<SkillFormError>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const resetForm = () => {
    setEditingId(null);
    setName('');
    setDescription('');
    setInstruction('');
    setError(null);
  };

  const startAdd = () => {
    resetForm();
    setConfirmDeleteId(null);
    setFormOpen(true);
  };

  const startEdit = (skill: CustomAiSkill) => {
    setConfirmDeleteId(null);
    setEditingId(skill.id);
    setName(skill.name);
    setDescription(skill.description);
    setInstruction(skill.instruction);
    setError(null);
    setFormOpen(true);
  };

  const cancel = () => {
    resetForm();
    setFormOpen(false);
  };

  const save = () => {
    const cleanName = normalizeAiSkillName(name);
    const cleanInstruction = normalizeAiSkillInstruction(instruction);
    if (!cleanName) {
      setError('name');
      return;
    }
    if (!cleanInstruction) {
      setError('instruction');
      return;
    }
    const cleanDescription = normalizeAiSkillDescription(description);
    if (editingId) {
      updateSettings({
        customAiSkills: skills.map((skill) => (skill.id === editingId ? {
          id: skill.id,
          name: cleanName,
          description: cleanDescription,
          instruction: cleanInstruction,
        } : skill)),
      });
    } else {
      if (skills.length >= MAX_CUSTOM_AI_SKILLS) return;
      const id = nextCustomAiSkillId(skills);
      updateSettings({
        customAiSkills: [...skills, { id, name: cleanName, description: cleanDescription, instruction: cleanInstruction }],
      });
    }
    resetForm();
    setFormOpen(false);
  };

  const remove = (id: string) => {
    updateSettings({ customAiSkills: skills.filter((skill) => skill.id !== id) });
    setConfirmDeleteId(null);
    if (editingId === id) cancel();
  };

  return (
    <div className="ai-skill-settings" aria-labelledby="settings-ai-skills">
      <div className="ai-skill-settings-head">
        <div>
          <h4 id="settings-ai-skills">{t('settings.ai.skillsTitle')}</h4>
          <p className="settings-field-desc">{t('settings.ai.skillsDesc')}</p>
        </div>
        <span className="ai-skill-count">{t('settings.ai.skillsCount', { count: skills.length, max: MAX_CUSTOM_AI_SKILLS })}</span>
      </div>

      {skills.length === 0 ? (
        <p className="ai-skill-empty">{t('settings.ai.skillEmpty')}</p>
      ) : (
        <ul className="ai-skill-list">
          {skills.map((skill) => (
            <li key={skill.id} className="ai-skill-item">
              <div className="ai-skill-item-text">
                <strong>{skill.name}</strong>
                {skill.description && <span>{skill.description}</span>}
              </div>
              <div className="ai-skill-item-actions">
                {confirmDeleteId === skill.id ? (
                  <>
                    <span className="ai-skill-confirm-text" role="status">{t('settings.ai.skillDeleteConfirm')}</span>
                    <button
                      type="button"
                      className="btn btn-small btn-ghost ai-skill-delete-confirm"
                      onClick={() => remove(skill.id)}
                      aria-label={`${t('settings.ai.skillDelete')}: ${skill.name}`}
                    >
                      <Trash2 size={12} /> {t('settings.ai.skillDelete')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-small btn-ghost"
                      onClick={() => setConfirmDeleteId(null)}
                    >
                      <X size={12} /> {t('settings.ai.skillCancel')}
                    </button>
                  </>
                ) : (
                  <>
                    <button
                      type="button"
                      className="btn btn-small btn-ghost"
                      onClick={() => startEdit(skill)}
                      aria-label={`${t('settings.ai.skillEdit')}: ${skill.name}`}
                    >
                      <Pencil size={12} /> {t('settings.ai.skillEdit')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-small btn-ghost"
                      onClick={() => setConfirmDeleteId(skill.id)}
                      aria-label={`${t('settings.ai.skillDelete')}: ${skill.name}`}
                    >
                      <Trash2 size={12} /> {t('settings.ai.skillDelete')}
                    </button>
                  </>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}

      {!formOpen && skills.length < MAX_CUSTOM_AI_SKILLS && (
        <button type="button" className="btn btn-small ai-skill-add" onClick={startAdd}>
          <Plus size={13} /> {t('settings.ai.skillAdd')}
        </button>
      )}
      {!formOpen && skills.length >= MAX_CUSTOM_AI_SKILLS && (
        <p className="ai-skill-limit">{t('settings.ai.skillLimit', { max: MAX_CUSTOM_AI_SKILLS })}</p>
      )}

      {formOpen && (
        <div className="ai-skill-form">
          <div className="ai-skill-form-head">
            <strong>{t(editingId ? 'settings.ai.skillEdit' : 'settings.ai.skillAdd')}</strong>
          </div>
          <div className="settings-field">
            <label htmlFor="settings-ai-skill-name">
              {t('settings.ai.skillNameLabel')}
              <span className="ai-skill-counter">{name.length}/{MAX_AI_SKILL_NAME_CHARS}</span>
            </label>
            <input
              id="settings-ai-skill-name"
              type="text"
              value={name}
              onChange={(event) => { setName(event.target.value); if (error === 'name') setError(null); }}
              placeholder={t('settings.ai.skillNamePlaceholder')}
              aria-invalid={error === 'name'}
              aria-describedby={error === 'name' ? 'settings-ai-skill-error' : undefined}
              maxLength={MAX_AI_SKILL_NAME_CHARS}
              autoComplete="off"
            />
            {error === 'name' && (
              <span id="settings-ai-skill-error" className="settings-field-error" role="alert">{t('settings.ai.skillErrorName')}</span>
            )}
          </div>
          <div className="settings-field">
            <label htmlFor="settings-ai-skill-desc">
              {t('settings.ai.skillDescLabel')}
              <span className="ai-skill-counter">{description.length}/{MAX_AI_SKILL_DESC_CHARS}</span>
            </label>
            <input
              id="settings-ai-skill-desc"
              type="text"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder={t('settings.ai.skillDescPlaceholder')}
              maxLength={MAX_AI_SKILL_DESC_CHARS}
              autoComplete="off"
            />
          </div>
          <div className="settings-field">
            <label htmlFor="settings-ai-skill-instruction">
              {t('settings.ai.skillInstructionLabel')}
              <span className="ai-skill-counter">{instruction.length}/{MAX_AI_SKILL_INSTRUCTION_CHARS}</span>
            </label>
            <textarea
              id="settings-ai-skill-instruction"
              className="ai-skill-textarea"
              value={instruction}
              onChange={(event) => { setInstruction(event.target.value); if (error === 'instruction') setError(null); }}
              placeholder={t('settings.ai.skillInstructionPlaceholder')}
              aria-invalid={error === 'instruction'}
              aria-describedby={error === 'instruction' ? 'settings-ai-skill-error' : 'settings-ai-skill-instruction-desc'}
              rows={3}
              maxLength={MAX_AI_SKILL_INSTRUCTION_CHARS}
            />
            {error === 'instruction' && (
              <span id="settings-ai-skill-error" className="settings-field-error" role="alert">{t('settings.ai.skillErrorInstruction')}</span>
            )}
            <span id="settings-ai-skill-instruction-desc" className="settings-field-desc">{t('settings.ai.skillInstructionDesc')}</span>
          </div>
          <div className="ai-skill-form-actions">
            <button type="button" className="btn btn-small btn-primary" onClick={save}>
              <Check size={13} /> {t('settings.ai.skillSave')}
            </button>
            <button type="button" className="btn btn-small btn-ghost" onClick={cancel}>
              <X size={13} /> {t('settings.ai.skillCancel')}
            </button>
          </div>
        </div>
      )}

      <p className="settings-ai-note">{t('settings.ai.skillNote')}</p>
    </div>
  );
}
