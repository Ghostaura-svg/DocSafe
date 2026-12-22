export const passwordHint =
  'Use 8–16 characters with an uppercase letter, a number and a special character.'

export function validNewPassword(value) {
  const length = Array.from(value).length
  return (
    length >= 8 &&
    length <= 16 &&
    /\p{Lu}/u.test(value) &&
    /\p{Nd}/u.test(value) &&
    /[\p{P}\p{S}]/u.test(value)
  )
}
