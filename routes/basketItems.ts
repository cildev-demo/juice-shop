/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { BasketItemModel } from '../models/basketitem'
import { QuantityModel } from '../models/quantity'
import * as challengeUtils from '../lib/challengeUtils'

import * as utils from '../lib/utils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

interface RequestWithRawBody extends Request {
  rawBody: string
}

function normalizeQuantity (value: unknown): number | undefined {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 1 ? value : undefined
  }
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (trimmed === '') {
      return undefined
    }
    const parsed = Number(trimmed)
    return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : undefined
  }
  return undefined
}

export function addBasketItem () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const result = utils.parseJsonCustom((req as RequestWithRawBody).rawBody)
    const productIds = []
    const basketIds = []
    const quantities = []

    for (let i = 0; i < result.length; i++) {
      if (result[i].key === 'ProductId') {
        productIds.push(result[i].value)
      } else if (result[i].key === 'BasketId') {
        basketIds.push(result[i].value)
      } else if (result[i].key === 'quantity') {
        quantities.push(result[i].value)
      }
    }

    const user = security.authenticatedUsers.from(req)
    const basketId = user?.bid
    if (user == null || basketId == null) {
      res.status(401).send('{\'error\' : \'Invalid BasketId\'}')
      return
    }

    const requestedBasketIds = basketIds.filter((value) => value !== undefined && value !== null && value !== 'undefined' && value !== '')
    const hasInvalidBasketId = requestedBasketIds.some((value) => Number(value) !== Number(basketId))
    challengeUtils.solveIf(challenges.basketManipulateChallenge, () => { return hasInvalidBasketId })

    if (hasInvalidBasketId) {
      res.status(401).send('{\'error\' : \'Invalid BasketId\'}')
      return
    }

    const quantity = normalizeQuantity(quantities[quantities.length - 1])
    if (quantity === undefined) {
      res.status(400).json({ error: 'Invalid quantity' })
      return
    }

    const basketItem = {
      ProductId: productIds[productIds.length - 1],
      BasketId: basketId,
      quantity
    }

    const basketItemInstance = BasketItemModel.build(basketItem)
    try {
      const addedBasketItem = await basketItemInstance.save()
      res.json({ status: 'success', data: addedBasketItem })
    } catch (error) {
      next(error)
    }
  }
}

export function quantityCheckBeforeBasketItemAddition () {
  return (req: Request, res: Response, next: NextFunction) => {
    const quantity = normalizeQuantity(req.body?.quantity)
    if (quantity === undefined) {
      res.status(400).json({ error: 'Invalid quantity' })
      return
    }
    req.body = { ...req.body, quantity }
    void quantityCheck(req, res, next, req.body.ProductId, quantity).catch((error: Error) => {
      next(error)
    })
  }
}
export function quantityCheckBeforeBasketItemUpdate () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const item = await BasketItemModel.findOne({ where: { id: req.params.id } })
      const user = security.authenticatedUsers.from(req)
      challengeUtils.solveIf(challenges.basketManipulateChallenge, () => { return user && req.body.BasketId && user.bid != req.body.BasketId }) // eslint-disable-line eqeqeq
      if (item != null && (user == null || user.bid == null || Number(item.BasketId) !== Number(user.bid))) {
        res.status(401).send('{\'error\' : \'Invalid BasketId\'}')
        return
      }
      const requestedQuantity = req.body.quantity
      let quantity: number | undefined
      if (requestedQuantity !== undefined && requestedQuantity !== null && requestedQuantity !== '') {
        quantity = normalizeQuantity(requestedQuantity)
        if (quantity === undefined) {
          res.status(400).json({ error: 'Invalid quantity' })
          return
        }
      }
      req.body = quantity !== undefined ? { quantity } : {}
      if (quantity !== undefined) {
        if (item == null) {
          throw new Error('No such item found!')
        }
        void quantityCheck(req, res, next, item.ProductId, quantity).catch((error: Error) => {
          next(error)
        })
      } else {
        next()
      }
    } catch (error) {
      next(error)
    }
  }
}

async function quantityCheck (req: Request, res: Response, next: NextFunction, id: number, quantity: number) {
  if (!Number.isSafeInteger(quantity) || quantity < 1) {
    res.status(400).json({ error: 'Invalid quantity' })
    return
  }

  const product = await QuantityModel.findOne({ where: { ProductId: id } })
  if (product == null) {
    throw new Error('No such product found!')
  }

  // is product limited per user and order, except if user is deluxe?
  if (!product.limitPerUser || (product.limitPerUser && product.limitPerUser >= quantity) || security.isDeluxe(req)) {
    if (product.quantity >= quantity) { // enough in stock?
      next()
    } else {
      res.status(400).json({ error: res.__('We are out of stock! Sorry for the inconvenience.') })
    }
  } else {
    res.status(400).json({ error: res.__('You can order only up to {{quantity}} items of this product.', { quantity: product.limitPerUser.toString() }) })
  }
}
