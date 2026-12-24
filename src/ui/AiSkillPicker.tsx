import { Sparkles } from 'lucide-react';
import type { AiSkill } from '../core/ai-skills';
import { useI18n } from '../i18n';

interface Props {
  skills: readonly AiSkill[];
  value: string;
  onChange: (skillId: string) => void;
  disabled?: boolean;
  id: string;
}

/** Compact skill selector used by AI chat and Code view. */
export default function AiSkillPicker({ skills, value, onChange, disabled, id }: Props) {
  const { t } = useI18n();
  const selected = skills.find((skill) => skill.id === value) ?? null;
  return (
    <label className="ai-skill-picker" htmlFor={id} title={selected?.description || t('ai.skills.label')}>
      <Sparkles size={12} aria-hidden="true" />
      <span className="ai-skill-picker-label">{t('ai.skills.label')}</span>
      <select
        id={id}
        value={selected ? selected.id : ''}
        onChange={(event) => onChange(event.target.value)}
        disabled={disabled}
        aria-label={t('ai.skills.label')}
        title={selected?.description || undefined}
      >
        <option value="">{t('ai.skills.none')}</option>
        {skills.map((skill) => (
          <option key={skill.id} value={skill.id}>{skill.name}</option>
        ))}
      </select>
    </label>
  );
}
