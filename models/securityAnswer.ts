/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type CreationOptional,
  type Sequelize
} from 'sequelize'
import * as security from '../lib/insecurity'

const HASH_PREFIX = 'scrypt'
const KEY_LENGTH = 64

export const hashSecurityAnswer = (answer: string): string => {
  const salt = crypto.randomBytes(16).toString('hex')
  const derived = crypto.scryptSync(answer, salt, KEY_LENGTH).toString('hex')
  return `${HASH_PREFIX}$${salt}$${derived}`
}

export const verifySecurityAnswer = (answer: string, stored: string): boolean => {
  if (typeof stored !== 'string') {
    return false
  }
  if (stored.startsWith(`${HASH_PREFIX}$`)) {
    const parts = stored.split('$')
    if (parts.length !== 3) {
      return false
    }
    const salt = parts[1]
    const expectedHex = parts[2]
    if (!salt || !expectedHex) {
      return false
    }
    const expected = Buffer.from(expectedHex, 'hex')
    if (expected.length !== KEY_LENGTH) {
      return false
    }
    const actual = crypto.scryptSync(answer, salt, KEY_LENGTH)
    return crypto.timingSafeEqual(expected, actual)
  }
  const legacyExpected = Buffer.from(security.hmac(answer), 'utf8')
  const legacyActual = Buffer.from(stored, 'utf8')
  return legacyExpected.length === legacyActual.length && crypto.timingSafeEqual(legacyExpected, legacyActual)
}

class SecurityAnswer extends Model<
InferAttributes<SecurityAnswer>,
InferCreationAttributes<SecurityAnswer>
> {
  declare SecurityQuestionId: number
  declare UserId: number
  declare id: CreationOptional<number>
  declare answer: string
}

const SecurityAnswerModelInit = (sequelize: Sequelize) => {
  SecurityAnswer.init(
    {
      UserId: {
        type: DataTypes.INTEGER,
        unique: true
      },
      SecurityQuestionId: {
        type: DataTypes.INTEGER
      },

      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      answer: {
        type: DataTypes.STRING,
        set (answer: string) {
          this.setDataValue('answer', hashSecurityAnswer(answer))
        }
      }
    },
    {
      tableName: 'SecurityAnswers',
      sequelize
    }
  )
}

export { SecurityAnswer as SecurityAnswerModel, SecurityAnswerModelInit }
