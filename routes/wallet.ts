/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { WalletModel } from '../models/wallet'
import { CardModel } from '../models/card'

export function getWalletBalance () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const wallet = await WalletModel.findOne({ where: { UserId: req.body.UserId } })
    if (wallet != null) {
      res.status(200).json({ status: 'success', data: wallet.balance })
    } else {
      res.status(404).json({ status: 'error' })
    }
  }
}

export function addWalletBalance () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const cardId = req.body.paymentId
    const card = cardId ? await CardModel.findOne({ where: { id: cardId, UserId: req.body.UserId } }) : null
    if (card != null) {
      const rawBalance: unknown = req.body.balance
      let balance = Number.NaN
      if (typeof rawBalance === 'number') {
        balance = rawBalance
      } else if (typeof rawBalance === 'string' && /^[1-9][0-9]{0,6}$/.test(rawBalance)) {
        balance = Number(rawBalance)
      }
      if (!Number.isSafeInteger(balance) || balance < 1 || balance > 1000000) {
        res.status(400).json({ status: 'error', message: 'Invalid balance.' })
        return
      }
      try {
        await WalletModel.increment({ balance }, { where: { UserId: req.body.UserId } })
        res.status(200).json({ status: 'success', data: balance })
      } catch {
        res.status(404).json({ status: 'error' })
      }
    } else {
      res.status(402).json({ status: 'error', message: 'Payment not accepted.' })
    }
  }
}
